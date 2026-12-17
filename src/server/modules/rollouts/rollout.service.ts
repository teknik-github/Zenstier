import "server-only";
import { Prisma } from "@/generated/prisma/client";
import {
  AgentRolloutDeviceState,
  AgentRolloutStatus,
  AuditAction,
  DeviceStatus,
} from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  getRelease,
  isNewer,
  listReleases,
  type AgentRelease,
} from "@/server/modules/devices/agent-update.service";
import {
  classifyDevice,
  resolveCanaryCount,
  type RolloutTargets,
} from "@/lib/rollout-plan";

/**
 * Staged rollouts of agent self-updates.
 *
 * A rollout fixes its target (the signed release per arch) and its scope (the
 * team's devices, or one group's, at creation) when it is created. The worker
 * then drives it (rollout.driver.ts): canary first, then waves, halting when
 * the failure threshold is crossed. Every update goes through
 * `sendAgentUpdate`, attributed to the creator.
 *
 * Like schedules, rollouts send without the per-command approval gate, so the
 * gate applies when a rollout is created or resumed (see the server actions).
 */

const log = logger.child({ module: "rollouts" });

export class RolloutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RolloutError";
  }
}

const ACTIVE = [AgentRolloutStatus.RUNNING, AgentRolloutStatus.PAUSED];

export interface CreateRolloutInput {
  groupId: string | null;
  canary: { count: number } | { percent: number };
  waveSize: number;
  waveIntervalMinutes: number;
  failureThresholdPercent: number;
  updateTimeoutMinutes: number;
  soakMinutes: number;
  /** Only send to devices while they are inside a maintenance window. */
  maintenanceOnly?: boolean;
}

/** Reads the `targets` column; tolerant of a hand-edited row. */
export function readTargets(value: unknown): RolloutTargets {
  if (!value || typeof value !== "object") return {};
  const out: RolloutTargets = {};
  for (const [arch, t] of Object.entries(value as Record<string, unknown>)) {
    if (t && typeof t === "object") {
      const { version, sha256 } = t as Record<string, unknown>;
      if (typeof version === "string" && typeof sha256 === "string") {
        out[arch] = { version, sha256 };
      }
    }
  }
  return out;
}

export async function createRollout(
  actor: { userId: string; teamId: string },
  input: CreateRolloutInput,
) {
  const { teamId } = actor;
  const active = await prisma.agentRollout.findUnique({
    where: { activeTeamId: teamId },
    select: { id: true },
  });
  if (active) {
    throw new RolloutError("A rollout is already running or paused. Cancel it or let it finish first.");
  }

  let scopeLabel = "All devices";
  if (input.groupId) {
    const group = await prisma.deviceGroup.findFirst({
      where: { id: input.groupId, teamId },
      select: { name: true },
    });
    if (!group) throw new RolloutError("Group not found");
    scopeLabel = group.name;
  }

  const devices = await prisma.device.findMany({
    where: { teamId, ...(input.groupId ? { groupId: input.groupId } : {}) },
    select: { id: true, status: true, arch: true, agentVersion: true },
    orderBy: [{ name: "asc" }, { id: "asc" }],
  });
  if (devices.length === 0) throw new RolloutError("There are no devices in scope");

  const archs = [...new Set(devices.flatMap((d) => (d.arch ? [d.arch] : [])))];
  const targets: RolloutTargets = {};
  for (const release of await Promise.all(archs.map((a) => getRelease(a)))) {
    if (release) targets[release.arch] = { version: release.version, sha256: release.sha256 };
  }

  const now = new Date();
  const rows = devices.map((d, position) => {
    const c = classifyDevice(d, targets);
    return {
      deviceId: d.id,
      position,
      arch: d.arch,
      fromVersion: d.agentVersion,
      targetVersion: c.targetVersion,
      state: c.state === "PENDING" ? AgentRolloutDeviceState.PENDING : AgentRolloutDeviceState.SKIPPED,
      error: c.state === "SKIPPED" ? c.reason : null,
      finishedAt: c.state === "SKIPPED" ? now : null,
    };
  });
  const eligible = rows.filter((r) => r.state === AgentRolloutDeviceState.PENDING);
  const onlineIds = new Set(
    devices.flatMap((d) => (d.status === DeviceStatus.ONLINE ? [d.id] : [])),
  );
  if (eligible.length === 0) {
    throw new RolloutError(
      "No device in scope needs the update: each is current, or has no signed release for its architecture",
    );
  }
  if (!eligible.some((r) => onlineIds.has(r.deviceId))) {
    throw new RolloutError("None of the devices that need the update is online");
  }

  const canaryCount = resolveCanaryCount(input.canary, eligible.length);
  try {
    const rollout = await prisma.$transaction(async (tx) => {
      const created = await tx.agentRollout.create({
        data: {
          teamId,
          createdById: actor.userId,
          activeTeamId: teamId,
          status: AgentRolloutStatus.RUNNING,
          targets,
          groupId: input.groupId,
          scopeLabel,
          canaryCount,
          canaryPercent: "percent" in input.canary ? input.canary.percent : null,
          waveSize: input.waveSize,
          waveIntervalMinutes: input.waveIntervalMinutes,
          failureThresholdPercent: input.failureThresholdPercent,
          updateTimeoutMinutes: input.updateTimeoutMinutes,
          soakMinutes: input.soakMinutes,
          maintenanceOnly: input.maintenanceOnly ?? false,
          devices: { createMany: { data: rows } },
        },
        select: { id: true },
      });
      await tx.auditLog.create({
        data: {
          userId: actor.userId,
          teamId,
          action: AuditAction.AGENT_ROLLOUT_CREATED,
          targetType: "agent_rollout",
          targetId: created.id,
          metadata: {
            scope: scopeLabel,
            versions: Object.fromEntries(Object.entries(targets).map(([a, t]) => [a, t.version])),
            devices: eligible.length,
            canary: canaryCount,
            waveSize: input.waveSize,
            ...(input.maintenanceOnly ? { maintenanceOnly: true } : {}),
          },
        },
      });
      return created;
    });
    log.info("agent rollout created", { rolloutId: rollout.id, teamId, devices: eligible.length });
    return { id: rollout.id, devices: eligible.length, canary: canaryCount };
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      throw new RolloutError("A rollout is already running or paused. Cancel it or let it finish first.");
    }
    throw err;
  }
}

async function audit(
  userId: string,
  teamId: string,
  action: AuditAction,
  rolloutId: string,
  metadata: Record<string, string | number | null>,
) {
  await prisma.auditLog.create({
    data: { userId, teamId, action, targetType: "agent_rollout", targetId: rolloutId, metadata },
  });
}

async function scopeOf(teamId: string, rolloutId: string) {
  const r = await prisma.agentRollout.findFirst({
    where: { id: rolloutId, teamId },
    select: { scopeLabel: true },
  });
  if (!r) throw new RolloutError("Rollout not found");
  return r.scopeLabel;
}

export async function pauseRollout(actor: { userId: string; teamId: string }, rolloutId: string) {
  const scope = await scopeOf(actor.teamId, rolloutId);
  const moved = await prisma.agentRollout.updateMany({
    where: { id: rolloutId, teamId: actor.teamId, status: AgentRolloutStatus.RUNNING },
    data: { status: AgentRolloutStatus.PAUSED, pausedAt: new Date() },
  });
  if (moved.count === 0) throw new RolloutError("Only a running rollout can be paused");
  await audit(actor.userId, actor.teamId, AuditAction.AGENT_ROLLOUT_PAUSED, rolloutId, { scope });
}

/** The caller applies the approval rule first (see the server action). */
export async function resumeRollout(actor: { userId: string; teamId: string }, rolloutId: string) {
  const scope = await scopeOf(actor.teamId, rolloutId);
  const moved = await prisma.agentRollout.updateMany({
    where: { id: rolloutId, teamId: actor.teamId, status: AgentRolloutStatus.PAUSED },
    data: { status: AgentRolloutStatus.RUNNING, pausedAt: null },
  });
  if (moved.count === 0) throw new RolloutError("Only a paused rollout can be resumed");
  await audit(actor.userId, actor.teamId, AuditAction.AGENT_ROLLOUT_RESUMED, rolloutId, { scope });
}

/**
 * Stops sending. Updates already sent cannot be recalled; the worker keeps
 * tracking them so the record shows how they ended.
 */
export async function cancelRollout(actor: { userId: string; teamId: string }, rolloutId: string) {
  const scope = await scopeOf(actor.teamId, rolloutId);
  const now = new Date();
  const moved = await prisma.agentRollout.updateMany({
    where: { id: rolloutId, teamId: actor.teamId, status: { in: ACTIVE } },
    data: {
      status: AgentRolloutStatus.CANCELLED,
      activeTeamId: null,
      finishedAt: now,
      pausedAt: null,
    },
  });
  if (moved.count === 0) throw new RolloutError("This rollout has already finished");
  const skipped = await prisma.agentRolloutDevice.updateMany({
    where: { rolloutId, state: AgentRolloutDeviceState.PENDING },
    data: { state: AgentRolloutDeviceState.SKIPPED, error: "Rollout cancelled", finishedAt: now },
  });
  await audit(actor.userId, actor.teamId, AuditAction.AGENT_ROLLOUT_CANCELLED, rolloutId, {
    scope,
    notSent: skipped.count,
  });
}

// ── Reads ───────────────────────────────────────────────────────────────────

export async function listRollouts(teamId: string, take = 10) {
  return prisma.agentRollout.findMany({
    where: { teamId },
    orderBy: { createdAt: "desc" },
    take,
    include: {
      createdBy: { select: { name: true, email: true } },
      devices: {
        orderBy: { position: "asc" },
        include: {
          device: { select: { deviceId: true, name: true, status: true, agentVersion: true, groupId: true } },
        },
      },
    },
  });
}

export interface VersionRow {
  version: string | null;
  arch: string | null;
  online: number;
  offline: number;
  /** null when there is no comparable release for the arch. */
  outdated: boolean | null;
}

export interface ScopeDevice {
  deviceId: string;
  groupId: string | null;
  online: boolean;
  /** The release this device would take, when it needs one. */
  updateTo: string | null;
}

/** Agent versions across the team, against the signed release per arch. */
export async function getFleetVersions(teamId: string) {
  const [devices, releases] = await Promise.all([
    prisma.device.findMany({
      where: { teamId },
      select: { deviceId: true, groupId: true, status: true, arch: true, agentVersion: true },
    }),
    listReleases(),
  ]);
  const byArch = new Map<string, AgentRelease>(releases.map((r) => [r.arch, r]));

  const rows = new Map<string, VersionRow>();
  const scope: ScopeDevice[] = [];
  let outdated = 0;
  let online = 0;
  for (const d of devices) {
    const release = d.arch ? byArch.get(d.arch) : undefined;
    const isOnline = d.status === DeviceStatus.ONLINE;
    const behind = release ? isNewer(release.version, d.agentVersion) : false;
    if (behind) outdated++;
    if (isOnline) online++;

    const key = `${d.agentVersion ?? ""}\u0000${d.arch ?? ""}`;
    const row = rows.get(key) ?? {
      version: d.agentVersion,
      arch: d.arch,
      online: 0,
      offline: 0,
      outdated: release && d.agentVersion ? behind : null,
    };
    if (isOnline) row.online++;
    else row.offline++;
    rows.set(key, row);

    scope.push({
      deviceId: d.deviceId,
      groupId: d.groupId,
      online: isOnline,
      updateTo: behind && release ? release.version : null,
    });
  }

  return {
    total: devices.length,
    online,
    outdated,
    releases: releases.sort((a, b) => a.arch.localeCompare(b.arch)),
    versions: [...rows.values()].sort(
      (a, b) =>
        (b.online + b.offline) - (a.online + a.offline) ||
        (a.version ?? "").localeCompare(b.version ?? ""),
    ),
    scope,
  };
}
