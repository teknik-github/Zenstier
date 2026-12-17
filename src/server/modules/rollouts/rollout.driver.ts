import "server-only";
import {
  AgentRolloutDeviceState,
  AgentRolloutStatus,
  AuditAction,
  DeviceStatus,
} from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { getRelease, sendAgentUpdate } from "@/server/modules/devices/agent-update.service";
import {
  evaluateSentDevice,
  isAtLeast,
  planNextStep,
  type RolloutDeviceState,
} from "@/lib/rollout-plan";
import { readTargets } from "./rollout.service";
import { MaintenanceLookup } from "@/server/modules/maintenance/maintenance.service";

/**
 * Worker side of staged rollouts. One tick:
 *
 *  1. Observes every device an update was sent to (whatever its rollout's
 *     status, so a halted or cancelled rollout still records how in-flight
 *     updates ended) and settles it SUCCEEDED or FAILED.
 *  2. For each RUNNING rollout, asks the planner what is next: wait, send a
 *     wave, halt, or complete.
 *
 * Every write is conditional on the state it moves from, so a tick racing a
 * pause or cancel from the dashboard, or a second worker, changes nothing it
 * should not. A device is claimed PENDING -> SENT before update_agent is
 * recorded and published, so it is sent to at most once per rollout.
 *
 * A `maintenanceOnly` rollout holds every pending device that is outside a
 * maintenance window: no wave includes it, and the rollout waits rather than
 * completing while such devices are online. Updates already sent are never
 * interrupted when a window closes; they are observed as usual.
 */

const log = logger.child({ module: "rollout-driver" });

const MAX_OBSERVED = 500;

async function observeSentDevices(now: Date) {
  const sent = await prisma.agentRolloutDevice.findMany({
    where: { state: AgentRolloutDeviceState.SENT },
    take: MAX_OBSERVED,
    orderBy: { sentAt: "asc" },
    select: {
      id: true,
      deviceId: true,
      commandId: true,
      targetVersion: true,
      sentAt: true,
      upgradedAt: true,
      upgradedSessionId: true,
      device: { select: { status: true, agentVersion: true, currentSessionId: true } },
      rollout: { select: { updateTimeoutMinutes: true, soakMinutes: true } },
    },
  });
  if (sent.length === 0) return;

  const commandIds = sent.flatMap((s) => (s.commandId ? [s.commandId] : []));
  const commands = new Map(
    (
      await prisma.command.findMany({
        where: { id: { in: commandIds } },
        select: { id: true, status: true, error: true },
      })
    ).map((c) => [c.id, c]),
  );

  // Automatic rollbacks the agents reported since their update was sent.
  // Matched on the server's receive time, not the device clock, and on the
  // release that failed, so an older rollback cannot fail a new attempt.
  const oldestSent = Math.min(...sent.map((s) => (s.sentAt ?? now).getTime()));
  const rollbacks = await prisma.agentUpdateRollback.findMany({
    where: {
      deviceId: { in: sent.map((s) => s.deviceId) },
      reportedAt: { gte: new Date(oldestSent) },
    },
    orderBy: { reportedAt: "asc" },
    select: { deviceId: true, fromVersion: true, toVersion: true, reason: true, reportedAt: true },
  });
  const rollbackFor = (s: (typeof sent)[number]) =>
    rollbacks.find(
      (r) =>
        r.deviceId === s.deviceId &&
        r.toVersion === s.targetVersion &&
        r.reportedAt.getTime() >= (s.sentAt ?? now).getTime(),
    ) ?? null;

  for (const s of sent) {
    const command = s.commandId ? commands.get(s.commandId) : undefined;
    const decision = evaluateSentDevice({
      commandStatus: command?.status ?? null,
      commandError: command?.error ?? null,
      deviceStatus: s.device.status,
      agentVersion: s.device.agentVersion,
      sessionId: s.device.currentSessionId,
      // Created with one; a missing target can only be a hand-edited row.
      targetVersion: s.targetVersion ?? "",
      sentAt: (s.sentAt ?? now).getTime(),
      upgradedAt: s.upgradedAt?.getTime() ?? null,
      upgradedSessionId: s.upgradedSessionId,
      now: now.getTime(),
      updateTimeoutMs: s.rollout.updateTimeoutMinutes * 60_000,
      soakMs: s.rollout.soakMinutes * 60_000,
      rollback: rollbackFor(s),
    });

    switch (decision.kind) {
      case "wait":
        break;
      case "upgraded":
        await prisma.agentRolloutDevice.updateMany({
          where: { id: s.id, state: AgentRolloutDeviceState.SENT, upgradedAt: null },
          data: { upgradedAt: now, upgradedSessionId: decision.sessionId },
        });
        break;
      case "succeeded":
        await prisma.agentRolloutDevice.updateMany({
          where: { id: s.id, state: AgentRolloutDeviceState.SENT },
          data: { state: AgentRolloutDeviceState.SUCCEEDED, finishedAt: now },
        });
        break;
      case "failed":
        await prisma.agentRolloutDevice.updateMany({
          where: { id: s.id, state: AgentRolloutDeviceState.SENT },
          data: {
            state: AgentRolloutDeviceState.FAILED,
            finishedAt: now,
            error: decision.error.slice(0, 500),
          },
        });
        log.warn("rollout device failed", { rolloutDeviceId: s.id, error: decision.error });
        break;
    }
  }
}

/** Moves a RUNNING rollout to COMPLETED or FAILED, once. */
async function finish(
  rollout: { id: string; teamId: string; createdById: string; scopeLabel: string },
  status: typeof AgentRolloutStatus.COMPLETED | typeof AgentRolloutStatus.FAILED,
  reason: string | null,
  now: Date,
) {
  const moved = await prisma.agentRollout.updateMany({
    where: { id: rollout.id, status: AgentRolloutStatus.RUNNING },
    data: { status, activeTeamId: null, finishedAt: now, haltReason: reason },
  });
  if (moved.count === 0) return;

  const counts = await prisma.agentRolloutDevice.groupBy({
    by: ["state"],
    where: { rolloutId: rollout.id },
    _count: { _all: true },
  });
  const n = (s: AgentRolloutDeviceState) => counts.find((c) => c.state === s)?._count._all ?? 0;

  await prisma.auditLog.create({
    data: {
      // Attributed to the creator, as alert firings are to the rule's owner.
      userId: rollout.createdById,
      teamId: rollout.teamId,
      action:
        status === AgentRolloutStatus.COMPLETED
          ? AuditAction.AGENT_ROLLOUT_COMPLETED
          : AuditAction.AGENT_ROLLOUT_FAILED,
      targetType: "agent_rollout",
      targetId: rollout.id,
      metadata: {
        scope: rollout.scopeLabel,
        reason,
        succeeded: n(AgentRolloutDeviceState.SUCCEEDED),
        failed: n(AgentRolloutDeviceState.FAILED),
        skipped: n(AgentRolloutDeviceState.SKIPPED),
      },
    },
  });
  log.info("agent rollout finished", { rolloutId: rollout.id, status, reason });
}

/** Whether the creator may still update agents in the team. */
async function creatorMayUpdate(userId: string, teamId: string) {
  const membership = await prisma.teamMember.findUnique({
    where: { teamId_userId: { teamId, userId } },
    select: { role: { select: { permissions: true } } },
  });
  return membership?.role.permissions.includes("device:update_agent") ?? false;
}

type RunningRollout = Awaited<ReturnType<typeof loadRunning>>[number];

function loadRunning() {
  return prisma.agentRollout.findMany({
    where: { status: AgentRolloutStatus.RUNNING },
    orderBy: { createdAt: "asc" },
    take: 50,
    select: {
      id: true,
      teamId: true,
      createdById: true,
      scopeLabel: true,
      targets: true,
      canaryCount: true,
      waveSize: true,
      waveIntervalMinutes: true,
      failureThresholdPercent: true,
      maintenanceOnly: true,
      devices: {
        select: {
          id: true,
          state: true,
          wave: true,
          position: true,
          finishedAt: true,
          device: { select: { id: true, status: true, groupId: true } },
        },
      },
    },
  });
}

async function advance(rollout: RunningRollout, now: Date, maintenance: MaintenanceLookup) {
  const held = new Set<string>();
  if (rollout.maintenanceOnly) {
    for (const d of rollout.devices) {
      if (d.state !== AgentRolloutDeviceState.PENDING) continue;
      if ((await maintenance.active(rollout.teamId, d.device)).length === 0) held.add(d.id);
    }
  }
  const step = planNextStep(
    {
      canaryCount: rollout.canaryCount,
      waveSize: rollout.waveSize,
      waveIntervalMs: rollout.waveIntervalMinutes * 60_000,
      failureThresholdPercent: rollout.failureThresholdPercent,
    },
    rollout.devices.map((d) => ({
      id: d.id,
      state: d.state as RolloutDeviceState,
      wave: d.wave,
      position: d.position,
      online: d.device.status === DeviceStatus.ONLINE,
      finishedAt: d.finishedAt?.getTime() ?? null,
      held: held.has(d.id),
    })),
    now.getTime(),
  );

  switch (step.kind) {
    case "wait":
      return;
    case "halt":
      await finish(rollout, AgentRolloutStatus.FAILED, step.reason, now);
      return;
    case "complete":
      if (step.skip.length > 0) {
        await prisma.agentRolloutDevice.updateMany({
          where: { id: { in: step.skip }, state: AgentRolloutDeviceState.PENDING },
          data: {
            state: AgentRolloutDeviceState.SKIPPED,
            error: "Offline for the rest of the rollout",
            finishedAt: now,
          },
        });
      }
      await finish(rollout, AgentRolloutStatus.COMPLETED, null, now);
      return;
    case "send":
      await sendWave(rollout, step.wave, step.deviceIds, now);
      return;
  }
}

async function sendWave(rollout: RunningRollout, wave: number, ids: string[], now: Date) {
  if (!(await creatorMayUpdate(rollout.createdById, rollout.teamId))) {
    await finish(
      rollout,
      AgentRolloutStatus.FAILED,
      "The member who started the rollout can no longer update agents",
      now,
    );
    return;
  }

  // The release per arch must still be the one the rollout was created
  // for: the server only serves the current binary, so a newer or re-signed
  // release means this rollout can no longer deliver its target.
  const targets = readTargets(rollout.targets);
  const entries = await prisma.agentRolloutDevice.findMany({
    where: { id: { in: ids }, rolloutId: rollout.id, state: AgentRolloutDeviceState.PENDING },
    orderBy: { position: "asc" },
    select: {
      id: true,
      device: {
        select: { id: true, deviceId: true, teamId: true, status: true, arch: true, agentVersion: true },
      },
    },
  });
  const releases = new Map<string, Awaited<ReturnType<typeof getRelease>>>();
  for (const arch of new Set(entries.flatMap((e) => (e.device.arch ? [e.device.arch] : [])))) {
    const release = await getRelease(arch);
    const target = targets[arch];
    if (target && (!release || release.version !== target.version || release.sha256 !== target.sha256)) {
      await finish(
        rollout,
        AgentRolloutStatus.FAILED,
        `The signed ${arch} release changed since the rollout started (${target.version} → ${release?.version ?? "none"})`,
        now,
      );
      return;
    }
    releases.set(arch, release);
  }

  // Paused or cancelled since this tick loaded it.
  const still = await prisma.agentRollout.findFirst({
    where: { id: rollout.id, status: AgentRolloutStatus.RUNNING },
    select: { id: true },
  });
  if (!still) return;

  let sentCount = 0;
  for (const { id, device } of entries) {
    if (device.teamId !== rollout.teamId) continue;
    const target = device.arch ? targets[device.arch] : undefined;
    const release = device.arch ? releases.get(device.arch) : null;
    if (!target || !release) {
      await skip(id, `No signed release for ${device.arch ?? "an unknown architecture"}`, now);
      continue;
    }
    if (isAtLeast(device.agentVersion, target.version)) {
      await skip(id, `Already on ${device.agentVersion}`, now);
      continue;
    }
    // Went offline since planning: stays PENDING for a later wave.
    if (device.status !== DeviceStatus.ONLINE) continue;

    const claimed = await prisma.agentRolloutDevice.updateMany({
      where: { id, state: AgentRolloutDeviceState.PENDING },
      data: {
        state: AgentRolloutDeviceState.SENT,
        wave,
        sentAt: new Date(),
        fromVersion: device.agentVersion,
      },
    });
    if (claimed.count === 0) continue;

    try {
      const { commandId } = await sendAgentUpdate(
        { userId: rollout.createdById, teamId: rollout.teamId },
        device,
        release,
        { rolloutId: rollout.id },
      );
      await prisma.agentRolloutDevice.update({ where: { id }, data: { commandId } });
      sentCount++;
    } catch (err) {
      // Never retried: the command may have gone out before the error.
      await prisma.agentRolloutDevice.updateMany({
        where: { id, state: AgentRolloutDeviceState.SENT },
        data: {
          state: AgentRolloutDeviceState.FAILED,
          finishedAt: new Date(),
          error: `Could not send the update: ${err instanceof Error ? err.message : String(err)}`.slice(0, 500),
        },
      });
      log.error("rollout send failed", { rolloutId: rollout.id, deviceId: device.deviceId, error: String(err) });
    }
  }
  log.info("rollout wave sent", { rolloutId: rollout.id, wave, devices: sentCount });
}

async function skip(id: string, reason: string, now: Date) {
  await prisma.agentRolloutDevice.updateMany({
    where: { id, state: AgentRolloutDeviceState.PENDING },
    data: { state: AgentRolloutDeviceState.SKIPPED, error: reason, finishedAt: now },
  });
}

let running = false;

/** One worker tick. Ticks never overlap: a slow one makes the next a no-op. */
export async function advanceRollouts(now: Date = new Date()): Promise<void> {
  if (running) return;
  running = true;
  try {
    await observeSentDevices(now);
    const maintenance = new MaintenanceLookup(now);
    for (const rollout of await loadRunning()) {
      try {
        await advance(rollout, now, maintenance);
      } catch (err) {
        log.error("rollout step failed", { rolloutId: rollout.id, error: String(err) });
      }
    }
  } finally {
    running = false;
  }
}
