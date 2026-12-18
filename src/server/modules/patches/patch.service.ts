import "server-only";
import { CommandStatus, DeviceStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  dispatchCommand,
  type DispatchOrigin,
} from "@/server/modules/commands/command.service";
import { requestFacts } from "@/server/modules/devices/facts.service";
import {
  PATCH_SCOPE_LABELS,
  PATCH_TIMEOUT_MS,
  isPatchScope,
  packageUpgradeCommandFor,
  patchCommandFor,
  type PatchScope,
} from "./patch-commands";

const log = logger.child({ module: "patches" });

export class PatchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PatchError";
  }
}

export interface PatchTarget {
  /** Public device ids. Ignored when a group is given. */
  deviceIds?: string[];
  groupId?: string | null;
  /** Public device ids the run is further limited to (maintenance windows). */
  restrictTo?: string[] | null;
}

export interface PatchOutcome {
  batches: { batchId: string; packageManager: string; devices: number }[];
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
}

/**
 * Installs updates on a set of devices.
 *
 * Devices are grouped by the package manager their inventory reports and each
 * group gets one batch through `dispatchCommand`, so a patch run has the same
 * history rows, rate limits and audit trail as any other command. The batch
 * is marked with the scope, which is how the worker knows to refresh the
 * inventory when each command finishes.
 */
/**
 * Devices that already have a patch run queued or running. A second run would
 * only contend for the package manager's lock, so both entry points skip them.
 */
async function devicesWithActivePatch(teamId: string, deviceIds: readonly string[]): Promise<Set<string>> {
  if (deviceIds.length === 0) return new Set();
  const rows = await prisma.command.findMany({
    where: {
      teamId,
      status: { in: [CommandStatus.PENDING, CommandStatus.DISPATCHED, CommandStatus.RUNNING] },
      batch: { patchScope: { not: null } },
      device: { deviceId: { in: [...deviceIds] } },
    },
    select: { device: { select: { deviceId: true } } },
  });
  return new Set(rows.map((r) => r.device.deviceId));
}

export async function dispatchPatch(
  userId: string,
  teamId: string,
  scope: PatchScope,
  target: PatchTarget,
  origin: DispatchOrigin = {},
): Promise<PatchOutcome> {
  if (target.groupId) {
    const group = await prisma.deviceGroup.findFirst({
      where: { id: target.groupId, teamId },
      select: { id: true },
    });
    if (!group) throw new PatchError("Group not found in this team");
  } else if (!target.deviceIds?.length) {
    throw new PatchError("Select at least one device or a group");
  }

  // Resolved within the team, so another team's device id does not match.
  const devices = await prisma.device.findMany({
    where: {
      teamId,
      ...(target.groupId
        ? { groupId: target.groupId }
        : { deviceId: { in: target.deviceIds } }),
      ...(target.restrictTo ? { AND: [{ deviceId: { in: target.restrictTo } }] } : {}),
    },
    select: {
      deviceId: true,
      status: true,
      facts: { select: { packageManager: true } },
    },
  });
  if (devices.length === 0) {
    throw new PatchError("No matching devices in this team");
  }

  const skipped: PatchOutcome["skipped"] = [];
  const byCommand = new Map<string, { packageManager: string; deviceIds: string[] }>();
  const busy = await devicesWithActivePatch(teamId, devices.map((d) => d.deviceId));
  for (const d of devices) {
    // Offline devices are filtered here rather than by dispatchCommand, which
    // rejects a call whose targets are all offline and would take the whole
    // package-manager group down with one sleeping host.
    if (d.status !== DeviceStatus.ONLINE) {
      skipped.push({ deviceId: d.deviceId, reason: "offline" });
      continue;
    }
    if (busy.has(d.deviceId)) {
      skipped.push({ deviceId: d.deviceId, reason: "a patch run is already in progress" });
      continue;
    }
    const pm = d.facts?.packageManager ?? null;
    const built = patchCommandFor(pm, scope);
    if (!built.ok) {
      skipped.push({ deviceId: d.deviceId, reason: built.reason });
      continue;
    }
    const entry = byCommand.get(built.command) ?? { packageManager: pm!, deviceIds: [] };
    entry.deviceIds.push(d.deviceId);
    byCommand.set(built.command, entry);
  }

  if (byCommand.size === 0) {
    const reasons = [...new Set(skipped.map((s) => s.reason))].join("; ");
    throw new PatchError(`Nothing to patch: ${reasons}`);
  }

  const batches: PatchOutcome["batches"] = [];
  const dispatched: PatchOutcome["dispatched"] = [];
  let firstError: Error | null = null;

  for (const [command, group] of byCommand) {
    try {
      const result = await dispatchCommand(
        userId,
        teamId,
        {
          command,
          deviceIds: group.deviceIds,
          // Recorded on the batch; the explicit device ids keep the targets
          // to this package manager's members.
          groupId: target.groupId ?? null,
          timeoutMs: PATCH_TIMEOUT_MS,
          useBroadcastTopic: false,
        },
        { ...origin, patch: scope },
      );
      batches.push({
        batchId: result.batchId,
        packageManager: group.packageManager,
        devices: result.dispatched.length,
      });
      dispatched.push(...result.dispatched);
      skipped.push(...result.skipped);
    } catch (err) {
      // One group failing (rate limit, approval policy) must not hide what
      // happened to the others.
      firstError ??= err as Error;
      const reason = err instanceof Error ? err.message : "dispatch failed";
      for (const deviceId of group.deviceIds) skipped.push({ deviceId, reason });
    }
  }

  if (batches.length === 0 && firstError) {
    throw firstError;
  }

  log.info("patch run dispatched", {
    scope,
    batches: batches.length,
    devices: dispatched.length,
    skipped: skipped.length,
  });
  return { batches, dispatched, skipped };
}

export interface PackageUpgradeOutcome extends PatchOutcome {
  /** Batches the team's approval policy held for review. */
  held: { requestId: string; devices: number; deviceIds: string[]; expiresAt: string; reasons: string[] }[];
}

/**
 * Upgrades named, already-installed packages on each device (the packages a
 * vulnerability scan flagged). Like dispatchPatch, every distinct script is
 * one batch through `dispatchCommand`, so the role allowlist, the approval
 * policy, rate limits and the audit trail all apply; the batch is marked
 * `patch: "packages"` so the inventory refreshes afterwards.
 */
export async function dispatchPackageUpgrade(
  userId: string,
  teamId: string,
  targets: readonly { deviceId: string; packages: readonly string[] }[],
  origin: DispatchOrigin = {},
): Promise<PackageUpgradeOutcome> {
  if (targets.length === 0) throw new PatchError("Nothing to upgrade");
  const wanted = new Map(targets.map((t) => [t.deviceId, t.packages]));
  const devices = await prisma.device.findMany({
    where: { teamId, deviceId: { in: [...wanted.keys()] } },
    select: { deviceId: true, status: true, facts: { select: { packageManager: true } } },
  });
  if (devices.length === 0) throw new PatchError("No matching devices in this team");

  const skipped: PatchOutcome["skipped"] = [];
  const byCommand = new Map<string, { packageManager: string; deviceIds: string[] }>();
  const busy = await devicesWithActivePatch(teamId, devices.map((d) => d.deviceId));
  for (const d of devices) {
    if (d.status !== DeviceStatus.ONLINE) {
      skipped.push({ deviceId: d.deviceId, reason: "offline" });
      continue;
    }
    if (busy.has(d.deviceId)) {
      skipped.push({ deviceId: d.deviceId, reason: "a patch run is already in progress" });
      continue;
    }
    const pm = d.facts?.packageManager ?? null;
    const built = packageUpgradeCommandFor(pm, wanted.get(d.deviceId) ?? []);
    if (!built.ok) {
      skipped.push({ deviceId: d.deviceId, reason: built.reason });
      continue;
    }
    const entry = byCommand.get(built.command) ?? { packageManager: pm!, deviceIds: [] };
    entry.deviceIds.push(d.deviceId);
    byCommand.set(built.command, entry);
  }
  if (byCommand.size === 0) {
    const reasons = [...new Set(skipped.map((s) => s.reason))].join("; ");
    throw new PatchError(`Nothing to upgrade: ${reasons}`);
  }

  const outcome: PackageUpgradeOutcome = { batches: [], dispatched: [], skipped, held: [] };
  let firstError: Error | null = null;
  for (const [command, group] of byCommand) {
    try {
      const result = await dispatchCommand(
        userId,
        teamId,
        { command, deviceIds: group.deviceIds, groupId: null, timeoutMs: PATCH_TIMEOUT_MS, useBroadcastTopic: false },
        { ...origin, patch: "packages" },
      );
      if (result.approval) {
        outcome.held.push({
          requestId: result.approval.requestId,
          devices: group.deviceIds.length,
          deviceIds: group.deviceIds,
          expiresAt: result.approval.expiresAt,
          reasons: result.approval.reasons,
        });
        continue;
      }
      outcome.batches.push({ batchId: result.batchId, packageManager: group.packageManager, devices: result.dispatched.length });
      outcome.dispatched.push(...result.dispatched);
      outcome.skipped.push(...result.skipped);
    } catch (err) {
      firstError ??= err as Error;
      const reason = err instanceof Error ? err.message : "dispatch failed";
      for (const deviceId of group.deviceIds) outcome.skipped.push({ deviceId, reason });
    }
  }
  if (outcome.batches.length === 0 && outcome.held.length === 0 && firstError) throw firstError;
  log.info("package upgrade dispatched", {
    batches: outcome.batches.length,
    held: outcome.held.length,
    devices: outcome.dispatched.length,
    skipped: outcome.skipped.length,
  });
  return outcome;
}

/**
 * Called by the worker for every terminal command result. When the command
 * was a patch run, asks the device for a fresh inventory so the update counts
 * and the reboot flag reflect what was just installed.
 */
export async function refreshFactsAfterPatch(
  publicDeviceId: string,
  commandId: string,
) {
  try {
    const command = await prisma.command.findUnique({
      where: { id: commandId },
      select: {
        batch: { select: { patchScope: true } },
        device: { select: { id: true, deviceId: true } },
      },
    });
    if (!command?.batch?.patchScope) return;
    // The worker already checked the device owns this command; this guards
    // against a future caller that has not.
    if (command.device.deviceId !== publicDeviceId) return;
    await requestFacts(command.device);
    log.info("inventory requested after patch run", { deviceId: publicDeviceId });
  } catch (err) {
    log.warn("could not request inventory after patch run", {
      deviceId: publicDeviceId,
      error: String(err),
    });
  }
}

// ── Overview ─────────────────────────────────────────────────────────────────

export function listPatchOverview(teamId: string) {
  return prisma.device.findMany({
    where: { teamId },
    orderBy: { name: "asc" },
    select: {
      deviceId: true,
      name: true,
      status: true,
      osName: true,
      osVersion: true,
      groupId: true,
      facts: {
        select: {
          packageManager: true,
          pendingUpdates: true,
          securityUpdates: true,
          rebootRequired: true,
          collectedAt: true,
          errors: true,
        },
      },
    },
  });
}

// ── Schedules ────────────────────────────────────────────────────────────────

export function listPatchSchedules(teamId: string) {
  return prisma.schedule.findMany({
    where: { teamId, patchScope: { not: null } },
    orderBy: [{ status: "asc" }, { name: "asc" }],
    include: { group: { select: { name: true } } },
  });
}

export interface PatchScheduleInput {
  name: string;
  cron: string;
  scope: PatchScope;
  groupId?: string | null;
  deviceIds?: string[];
  maintenanceOnly?: boolean;
}

export async function createPatchSchedule(
  userId: string,
  teamId: string,
  input: PatchScheduleInput,
) {
  const { createSchedule } = await import(
    "@/server/modules/schedules/schedule.service"
  );
  // `command` is only a label for patch schedules: each run builds the real
  // script from the targets' current package managers.
  return createSchedule(userId, teamId, {
    name: input.name,
    command: PATCH_SCOPE_LABELS[input.scope],
    cron: input.cron,
    groupId: input.groupId ?? null,
    deviceIds: input.deviceIds,
    timeoutMs: PATCH_TIMEOUT_MS,
    patchScope: input.scope,
    maintenanceOnly: input.maintenanceOnly ?? false,
  });
}

/**
 * Loads a patch schedule within the team. Patch schedule management is gated
 * on device:patch, so it must not reach ordinary command schedules.
 */
export async function findPatchSchedule(teamId: string, scheduleId: string) {
  const schedule = await prisma.schedule.findFirst({
    where: { id: scheduleId, teamId, patchScope: { not: null } },
    select: { id: true },
  });
  if (!schedule) throw new PatchError("Patch schedule not found");
  return schedule;
}

/** Runs a due patch schedule; used by the schedule runner. */
export function runPatchSchedule(
  schedule: {
    id: string;
    userId: string;
    teamId: string;
    patchScope: string | null;
    groupId: string | null;
    deviceIds: string[];
  },
  /** Maintenance-only schedules: the targets inside a window. */
  restrictTo: string[] | null = null,
) {
  if (!isPatchScope(schedule.patchScope)) {
    throw new PatchError(`Unknown patch scope: ${schedule.patchScope}`);
  }
  // Like any schedule, its activation went through approval when the policy
  // holds patch runs, and the runner re-checked the creator and that
  // approval just now (scheduleRunProblem), so the run is not held again.
  return dispatchPatch(
    schedule.userId,
    schedule.teamId,
    schedule.patchScope,
    { groupId: schedule.groupId, deviceIds: schedule.deviceIds, restrictTo },
    { scheduleId: schedule.id },
  );
}
