import "server-only";
import { Prisma } from "@/generated/prisma/client";
import { AuditAction, IntegrityState } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import type { AllowReport, IntegrityReport } from "@/lib/protocol";
import { commandKeyCertificate } from "@/server/infrastructure/mqtt/command-signing";
import {
  evaluateIntegrity,
  snapshotFromReport,
  type ExpectedBinary,
  type IntegritySnapshot,
  type PreviousBinary,
} from "./integrity-evaluate";
import { desiredPins, pinStatus } from "./tls-pins";

/**
 * Agent tamper detection.
 *
 * Each agent reports hashes of its running binary, its unit files and a
 * normalised view of its config, plus its TLS pins, on every connect and
 * with each inventory collection. The first report becomes the device's
 * baseline. A later report that differs in a way Zenstier did not cause (see
 * integrity-evaluate.ts for what counts) marks the device SUSPECTED, audits
 * DEVICE_TAMPER_SUSPECTED, fires TAMPER alert rules and fails the
 * agent_integrity compliance check, until a member with
 * `device:manage_integrity` accepts the current state as the new baseline.
 *
 * Binary hashes are also checked against signed releases: every release
 * Zenstier has offered is remembered in agent_release_hashes, so an agent
 * whose binary differs from the release for its own version and arch is
 * suspicious from its first report. Builds with no signed release (dev
 * builds) are baselined on first sight.
 *
 * A root attacker on the host can make the agent report anything. This
 * catches careless tampering and drift, not a determined attacker.
 */

const log = logger.child({ module: "integrity" });

export interface IntegrityDevice {
  id: string;
  deviceId: string;
  teamId: string;
  name: string;
  arch: string | null;
  agentVersion: string | null;
}

const stripV = (v: string) => v.replace(/^v/, "");

/** Remembers a signed release's binary hash. Idempotent. */
export async function rememberRelease(release: { version: string; arch: string; sha256: string }) {
  await prisma.agentReleaseHash.upsert({
    where: {
      version_arch_sha256: {
        version: stripV(release.version),
        arch: release.arch,
        sha256: release.sha256,
      },
    },
    create: { version: stripV(release.version), arch: release.arch, sha256: release.sha256 },
    update: {},
  });
}

/**
 * Hashes of signed releases for a version and arch: those Zenstier has sent
 * before, plus the release currently offered if it is that version.
 */
async function releaseHashes(version: string | null, arch: string | null): Promise<string[]> {
  if (!version || !arch) return [];
  const v = stripV(version);
  try {
    const { getRelease } = await import("./agent-update.service");
    const current = await getRelease(arch);
    if (current && stripV(current.version) === v) await rememberRelease(current);
  } catch (err) {
    log.warn("could not read the current agent release", { error: String(err) });
  }
  const rows = await prisma.agentReleaseHash.findMany({
    where: { version: v, arch },
    select: { sha256: true },
  });
  return rows.map((r) => r.sha256);
}

/**
 * Called when Zenstier sends update_agent: the binary the device should come
 * back with. A change to that hash is the update, not tampering.
 */
export async function expectAgentUpdate(
  devicePk: string,
  release: { version: string; arch: string; sha256: string },
) {
  await rememberRelease(release);
  const expected: ExpectedBinary = {
    sha256: release.sha256,
    version: stripV(release.version),
    at: new Date().toISOString(),
  };
  // No row yet (agent too old to report, or never connected): nothing to
  // compare against, so nothing to expect either.
  await prisma.deviceIntegrity.updateMany({
    where: { deviceId: devicePk },
    data: { expectedBinary: expected as unknown as Prisma.InputJsonValue },
  });
}

async function rollbackRestoredPrevious(
  devicePk: string,
  version: string | null,
  previous: PreviousBinary | null,
): Promise<boolean> {
  if (!previous || !version) return false;
  const row = await prisma.agentUpdateRollback.findFirst({
    where: {
      deviceId: devicePk,
      fromVersion: { in: [stripV(version), `v${stripV(version)}`] },
      reportedAt: { gte: new Date(previous.replacedAt) },
    },
    select: { id: true },
  });
  return row !== null;
}

function asJson(v: unknown): Prisma.InputJsonValue {
  return v as Prisma.InputJsonValue;
}

/**
 * Records one integrity report and updates the device's state. Never throws
 * for a bad report; database errors propagate to the caller, which logs them.
 */
export async function recordIntegrity(
  device: IntegrityDevice,
  report: IntegrityReport,
  opts: { agentVersion?: string | null; skipCompliance?: boolean } = {},
): Promise<void> {
  const now = new Date();
  const observed = snapshotFromReport(report, opts.agentVersion ?? device.agentVersion);
  const arch = report.arch ?? device.arch;
  const existing = await prisma.deviceIntegrity.findUnique({ where: { deviceId: device.id } });

  const previous = existing
    ? {
        state: existing.state,
        baseline: existing.baseline as unknown as IntegritySnapshot,
        reasons: existing.reasons,
        expectedBinary: (existing.expectedBinary as unknown as ExpectedBinary | null) ?? null,
        previousBinary: (existing.previousBinary as unknown as PreviousBinary | null) ?? null,
      }
    : null;

  const desired = desiredPins();
  const result = evaluateIntegrity({
    previous,
    observed,
    arch,
    releaseHashes: await releaseHashes(observed.agentVersion, arch),
    rollbackRestoredPrevious: await rollbackRestoredPrevious(
      device.id,
      observed.agentVersion,
      previous?.previousBinary ?? null,
    ),
    desiredPins: desired ? { broker: desired.broker, server: desired.server } : null,
    now,
  });

  const data = {
    state: result.state as IntegrityState,
    reported: asJson(report),
    reportedAt: now,
    binaryVerdict: result.binaryVerdict,
    reasons: result.reasons,
    expectedBinary: result.expectedBinary ? asJson(result.expectedBinary) : Prisma.DbNull,
    previousBinary: result.previousBinary ? asJson(result.previousBinary) : Prisma.DbNull,
    ...(result.baselineChanged ? { baseline: asJson(result.baseline), baselineAt: now } : {}),
    ...(result.becameSuspected ? { suspectedAt: now } : {}),
  };

  if (!existing) {
    try {
      await prisma.deviceIntegrity.create({
        data: {
          deviceId: device.id,
          ...data,
          baseline: asJson(result.baseline),
          baselineAt: now,
        },
      });
    } catch (err) {
      // A status and a facts report raced; the other one set the baseline.
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") return;
      throw err;
    }
  } else {
    // Conditional on the row not having moved since it was read, so an
    // acknowledgement made meanwhile is not overwritten.
    const { count } = await prisma.deviceIntegrity.updateMany({
      where: { deviceId: device.id, updatedAt: existing.updatedAt },
      data,
    });
    if (count === 0) {
      log.info("integrity row changed while evaluating; skipping this report", {
        deviceId: device.deviceId,
      });
      return;
    }
  }

  if (result.newReasons.length > 0 && result.state === IntegrityState.SUSPECTED) {
    log.warn("agent tamper suspected", { deviceId: device.deviceId, reasons: result.newReasons });
    await prisma.auditLog.create({
      data: {
        userId: null,
        teamId: device.teamId,
        action: AuditAction.DEVICE_TAMPER_SUSPECTED,
        targetType: "device",
        targetId: device.id,
        metadata: {
          deviceId: device.deviceId,
          name: device.name,
          reasons: result.newReasons,
          binaryVerdict: result.binaryVerdict,
          agentVersion: observed.agentVersion,
        },
      },
    });
  }

  const stateChanged = !existing || existing.state !== result.state;
  if (stateChanged && !opts.skipCompliance) {
    const { evaluateDevice } = await import("@/server/modules/compliance/compliance.service");
    await evaluateDevice(device.id).catch((err) =>
      log.warn("compliance evaluation failed", { deviceId: device.deviceId, error: String(err) }),
    );
  }
}

export class IntegrityError extends Error {}

/**
 * Accepts the device's latest report as its baseline and clears the
 * suspicion. `publicDeviceId` is re-resolved against the team.
 */
export async function acknowledgeIntegrity(
  actor: { userId: string; teamId: string },
  publicDeviceId: string,
): Promise<void> {
  const device = await prisma.device.findFirst({
    where: { teamId: actor.teamId, deviceId: publicDeviceId },
    select: { id: true, deviceId: true, name: true, agentVersion: true, integrity: true },
  });
  if (!device) throw new IntegrityError("Device not found");
  const row = device.integrity;
  if (!row) throw new IntegrityError("This device has not reported its integrity yet");

  const report = row.reported as unknown as IntegrityReport;
  const baseline = snapshotFromReport(report, device.agentVersion);
  const now = new Date();
  const { count } = await prisma.deviceIntegrity.updateMany({
    where: { deviceId: device.id, updatedAt: row.updatedAt },
    data: {
      state: IntegrityState.OK,
      baseline: asJson(baseline),
      baselineAt: now,
      reasons: [],
      acknowledgedAt: now,
      acknowledgedBy: actor.userId,
    },
  });
  if (count === 0) {
    throw new IntegrityError("A new report arrived meanwhile; review it and try again");
  }
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.DEVICE_TAMPER_ACKNOWLEDGED,
      targetType: "device",
      targetId: device.id,
      metadata: {
        deviceId: device.deviceId,
        name: device.name,
        previousState: row.state,
        reasons: row.reasons,
        binarySha256: baseline.binarySha256,
        agentVersion: baseline.agentVersion,
      },
    },
  });
  const { evaluateDevice } = await import("@/server/modules/compliance/compliance.service");
  await evaluateDevice(device.id).catch((err) =>
    log.warn("compliance evaluation failed", { deviceId: device.deviceId, error: String(err) }),
  );
}

/** Integrity state per device, for compliance and alerts. */
export async function integrityByDevice(
  deviceIds: string[],
): Promise<Map<string, { state: IntegrityState; reasons: string[] }>> {
  if (deviceIds.length === 0) return new Map();
  const rows = await prisma.deviceIntegrity.findMany({
    where: { deviceId: { in: deviceIds } },
    select: { deviceId: true, state: true, reasons: true },
  });
  return new Map(rows.map((r) => [r.deviceId, { state: r.state, reasons: r.reasons }]));
}

export interface IntegrityView {
  state: "OK" | "SUSPECTED";
  reasons: string[];
  binaryVerdict: string;
  reportedAt: Date;
  baselineAt: Date;
  suspectedAt: Date | null;
  acknowledgedAt: Date | null;
  rows: { label: string; expected: string; reported: string }[];
  pins: {
    broker: "enforced" | "pending" | "missing" | "unpinned";
    server: "enforced" | "pending" | "missing" | "unpinned";
    configured: boolean;
  };
  /**
   * The command-signing key the agent holds against the server's: "current"
   * (matches), "other" (a different key; it is being re-sent), "none" (the
   * agent refuses every command until it gets one), "unknown" (an agent
   * that predates signing).
   */
  commandKey: { state: "current" | "other" | "none" | "unknown"; agentKeyId: string | null; serverKeyId: string | null };
  /** The host's local allow list; null from agents that predate it. */
  allow: AllowReport | null;
}

/** Baseline against latest report, for the device page. */
export async function getIntegrityView(devicePk: string): Promise<IntegrityView | null> {
  const row = await prisma.deviceIntegrity.findUnique({ where: { deviceId: devicePk } });
  if (!row) return null;
  const report = row.reported as unknown as IntegrityReport;
  const baseline = row.baseline as unknown as IntegritySnapshot;
  const seen = snapshotFromReport(report, null);
  const v = (x: string | number | null | undefined) => (x === null || x === undefined ? "—" : String(x));

  const rows: IntegrityView["rows"] = [
    { label: "Agent version", expected: v(baseline.agentVersion), reported: v(seen.agentVersion) },
    { label: "Binary SHA-256", expected: v(baseline.binarySha256), reported: v(seen.binarySha256) },
    { label: "Config SHA-256", expected: v(baseline.configSha256), reported: v(seen.configSha256) },
    {
      label: "Config mode / owner",
      expected: `${v(baseline.configMode)} ${v(baseline.configUid)}:${v(baseline.configGid)}`,
      reported: `${v(seen.configMode)} ${v(seen.configUid)}:${v(seen.configGid)}`,
    },
  ];
  const unitPaths = [...new Set([...baseline.units, ...seen.units].map((u) => u.path))].sort();
  for (const path of unitPaths) {
    rows.push({
      label: path,
      expected: v(baseline.units.find((u) => u.path === path)?.sha256 ?? "absent"),
      reported: v(seen.units.find((u) => u.path === path)?.sha256 ?? "absent"),
    });
  }

  const desired = desiredPins();
  return {
    state: row.state,
    reasons: row.reasons,
    binaryVerdict: row.binaryVerdict,
    reportedAt: row.reportedAt,
    baselineAt: row.baselineAt,
    suspectedAt: row.suspectedAt,
    acknowledgedAt: row.acknowledgedAt,
    rows,
    pins: { ...pinStatus(report.tls_pins, desired), configured: desired !== null },
    commandKey: commandKeyState(report.command_key, commandKeyCertificate()?.keyId ?? null),
    allow: report.allow ?? null,
  };
}

function commandKeyState(
  reported: IntegrityReport["command_key"],
  serverKeyId: string | null,
): IntegrityView["commandKey"] {
  const agentKeyId = reported?.key_id || null;
  const state = !reported ? "unknown" : !agentKeyId ? "none" : agentKeyId === serverKeyId ? "current" : "other";
  return { state, agentKeyId, serverKeyId };
}
