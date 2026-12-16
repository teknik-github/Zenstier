import "server-only";
import { randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile, readdir, stat } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { AuditAction, CommandStatus, DeviceStatus } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { publishCommand } from "@/server/infrastructure/mqtt/publisher";
import { PROTOCOL_VERSION, topics } from "@/lib/protocol";
import { holdAgentUpdateIfRequired } from "@/server/modules/approvals/agent-update.gate";
import { expectAgentUpdate } from "@/server/modules/devices/integrity.service";

const log = logger.child({ module: "agent-update" });

const ARCH = /^[a-z0-9]+$/;

const releaseSchema = z.object({
  version: z.string().regex(/^v?\d+\.\d+\.\d+([-+].*)?$/),
  arch: z.string().regex(ARCH),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  size: z.number().int().positive(),
  signature: z.string().min(1),
});

export type AgentRelease = z.infer<typeof releaseSchema>;

function binaryPath(arch: string) {
  if (!ARCH.test(arch)) throw new Error("invalid arch");
  return path.join(path.resolve(env.AGENT_RELEASES_DIR), `zenstier-linux-${arch}`);
}

/**
 * The signed release for an arch, or null. The signature is not checked
 * here: the agent checks it against its embedded key, which is the only
 * check that matters. The size is, so a rebuilt binary that was not
 * re-signed is not offered.
 */
export async function getRelease(arch: string): Promise<AgentRelease | null> {
  if (!ARCH.test(arch)) return null;
  try {
    const file = binaryPath(arch);
    const raw = JSON.parse(await readFile(`${file}.release.json`, "utf8"));
    const release = releaseSchema.parse(raw);
    if (release.arch !== arch) return null;
    const { size } = await stat(file);
    if (size !== release.size) {
      log.warn("agent binary changed since it was signed; not offering it", { arch });
      return null;
    }
    return release;
  } catch {
    return null;
  }
}

function parse(v: string): number[] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/** Mirrors the agent's rule: strictly newer, by MAJOR.MINOR.PATCH. */
export function isNewer(candidate: string, current: string | null): boolean {
  const a = parse(candidate);
  const b = current ? parse(current) : null;
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i]! > b[i]!;
  return false;
}

/** The update a device could take right now, if any. */
export async function availableUpdate(device: { arch: string | null; agentVersion: string | null }) {
  if (!device.arch) return null;
  const release = await getRelease(device.arch);
  return release && isNewer(release.version, device.agentVersion) ? release : null;
}

export async function openReleaseBinary(arch: string) {
  const release = await getRelease(arch);
  if (!release) return null;
  return { stream: createReadStream(binaryPath(arch)), size: release.size };
}

/**
 * Sends update_agent to one team device, unless the approval policy holds it.
 * `approvedRequestId` is server-internal: only the approval service sets it.
 */
export async function requestAgentUpdate(
  actor: { userId: string; teamId: string },
  publicDeviceId: string,
  opts: { approvedRequestId?: string } = {},
) {
  if (!opts.approvedRequestId) {
    const held = await holdAgentUpdateIfRequired(actor, publicDeviceId);
    if (held) return { approval: held };
  }
  const device = await prisma.device.findFirst({
    where: { teamId: actor.teamId, deviceId: publicDeviceId },
    select: { id: true, deviceId: true, status: true, arch: true, agentVersion: true },
  });
  if (!device) throw new Error("Device not found");
  if (device.status !== DeviceStatus.ONLINE) throw new Error("Device is offline");
  const release = await availableUpdate(device);
  if (!release) throw new Error("No newer signed release for this device");

  return sendAgentUpdate(actor, device, release);
}

/**
 * Records and publishes update_agent to one device, with no checks of its
 * own: callers decide the device should get `release`. Staged rollouts call
 * this directly, attributed to the rollout's creator.
 */
export async function sendAgentUpdate(
  actor: { userId: string; teamId: string },
  device: { id: string; deviceId: string; agentVersion: string | null },
  release: AgentRelease,
  extra?: { rolloutId?: string },
) {
  const commandId = randomUUID();
  const issuedAt = new Date();
  const timeoutMs = 5 * 60_000;
  await prisma.$transaction([
    prisma.command.create({
      data: {
        id: commandId,
        correlationId: commandId,
        userId: actor.userId,
        teamId: actor.teamId,
        deviceId: device.id,
        command: `[agent update${extra?.rolloutId ? ", rollout" : ""}] ${device.agentVersion ?? "?"} → ${release.version}`,
        status: CommandStatus.PENDING,
        timeoutMs,
      },
    }),
    prisma.auditLog.create({
      data: {
        userId: actor.userId,
        teamId: actor.teamId,
        action: AuditAction.AGENT_UPDATE_REQUESTED,
        targetType: "device",
        targetId: device.deviceId,
        metadata: {
          from: device.agentVersion,
          to: release.version,
          sha256: release.sha256,
          ...(extra?.rolloutId ? { rolloutId: extra.rolloutId } : {}),
        },
      },
    }),
  ]);

  // Before publishing: the agent can be back on the new binary within
  // seconds, and that change must not look like tampering.
  await expectAgentUpdate(device.id, release);

  await publishCommand(topics.command(device.deviceId), {
    v: PROTOCOL_VERSION,
    id: commandId,
    type: "update_agent",
    issued_at: issuedAt.toISOString(),
    expires_at: new Date(issuedAt.getTime() + 2 * 60_000).toISOString(),
    issued_by: actor.userId,
    timeout_sec: timeoutMs / 1000,
    update: {
      version: release.version,
      arch: release.arch,
      url: `/api/v1/agent/releases/${release.arch}`,
      sha256: release.sha256,
      signature: release.signature,
    },
  });
  await prisma.command.update({
    where: { id: commandId },
    data: { status: CommandStatus.DISPATCHED, dispatchedAt: new Date() },
  });
  log.info("agent update requested", {
    deviceId: device.deviceId,
    to: release.version,
    rolloutId: extra?.rolloutId,
  });
  return { commandId, version: release.version };
}

const RELEASE_FILE = /^zenstier-linux-([a-z0-9]+)\.release\.json$/;

/** Every signed release on disk that is currently offered, one per arch. */
export async function listReleases(): Promise<AgentRelease[]> {
  let names: string[];
  try {
    names = await readdir(path.resolve(env.AGENT_RELEASES_DIR));
  } catch {
    return [];
  }
  const archs = names.flatMap((n) => RELEASE_FILE.exec(n)?.[1] ?? []);
  const releases = await Promise.all(archs.map((a) => getRelease(a)));
  return releases.filter((r): r is AgentRelease => r !== null);
}
