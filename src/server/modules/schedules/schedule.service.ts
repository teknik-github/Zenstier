import "server-only";
import { CronExpressionParser } from "cron-parser";
import { AuditAction, ScheduleStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { MaintenanceLookup } from "@/server/modules/maintenance/maintenance.service";

const log = logger.child({ module: "schedules" });

export class ScheduleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScheduleError";
  }
}

/**
 * Schedules are evaluated in UTC.
 *
 * Local time would mean a daily job silently running twice, or not at all, on
 * the two days a year the clocks change — which for a job that restarts
 * services is not a theoretical problem.
 */
const CRON_TZ = "UTC";

export function nextRun(cron: string, after: Date = new Date()): Date {
  try {
    return CronExpressionParser.parse(cron, {
      tz: CRON_TZ,
      currentDate: after,
    })
      .next()
      .toDate();
  } catch (err) {
    throw new ScheduleError(`Invalid cron expression: ${(err as Error).message}`);
  }
}

export function describeCron(cron: string): string {
  try {
    const next = nextRun(cron);
    return `next ${next.toISOString().replace("T", " ").slice(0, 16)} UTC`;
  } catch {
    return "invalid";
  }
}

export async function listSchedules(teamId: string) {
  const rows = await prisma.schedule.findMany({
    where: { teamId },
    orderBy: [{ status: "asc" }, { name: "asc" }],
    include: {
      group: { select: { id: true, name: true } },
      user: { select: { name: true, email: true } },
    },
  });
  const approverIds = [...new Set(rows.flatMap((r) => (r.approvedById ? [r.approvedById] : [])))];
  const approvers = approverIds.length
    ? await prisma.user.findMany({ where: { id: { in: approverIds } }, select: { id: true, name: true, email: true } })
    : [];
  const byId = new Map(approvers.map((u) => [u.id, u]));
  return rows.map((r) => ({ ...r, approvedBy: r.approvedById ? (byId.get(r.approvedById) ?? null) : null }));
}

export interface ScheduleInput {
  name: string;
  command: string;
  cron: string;
  groupId?: string | null;
  deviceIds?: string[];
  timeoutMs?: number;
  /** Patch schedules only; see modules/patches. */
  patchScope?: string | null;
  /** Only run on targets inside a maintenance window. */
  maintenanceOnly?: boolean;
}

async function validateTargets(teamId: string, input: ScheduleInput) {
  if (input.groupId) {
    const group = await prisma.deviceGroup.findFirst({
      where: { id: input.groupId, teamId },
    });
    if (!group) throw new ScheduleError("Group not found");
    return;
  }
  if (!input.deviceIds?.length) {
    throw new ScheduleError("Pick at least one device, or a group");
  }
  const owned = await prisma.device.count({
    where: { teamId, deviceId: { in: input.deviceIds } },
  });
  if (owned !== input.deviceIds.length) {
    throw new ScheduleError("One or more devices are not in this team");
  }
}

export async function createSchedule(
  userId: string,
  teamId: string,
  input: ScheduleInput,
) {
  const name = input.name.trim();
  const command = input.command.trim();
  if (!name) throw new ScheduleError("Name is required");
  if (!command) throw new ScheduleError("Command is required");

  // Fail on a bad expression now, rather than silently never running.
  nextRun(input.cron);
  await validateTargets(teamId, input);

  // Created paused: it only turns on through activation, which holds it for
  // approval when the policy would hold its runs.
  const schedule = await prisma.schedule.create({
    data: {
      teamId,
      userId,
      name,
      command,
      cron: input.cron.trim(),
      groupId: input.groupId ?? null,
      deviceIds: input.groupId ? [] : (input.deviceIds ?? []),
      timeoutMs: input.timeoutMs ?? 60_000,
      patchScope: input.patchScope ?? null,
      maintenanceOnly: input.maintenanceOnly ?? false,
      status: ScheduleStatus.PAUSED,
      nextRunAt: null,
    },
  });

  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.SCHEDULE_CREATED,
      targetType: "schedule",
      targetId: schedule.id,
      metadata: { name, cron: input.cron, command, ...(input.maintenanceOnly ? { maintenanceOnly: true } : {}) },
    },
  });
  log.info("schedule created", { id: schedule.id, cron: input.cron });

  const { requestScheduleActivation } = await import(
    "@/server/modules/approvals/approval.service"
  );
  const activation = await requestScheduleActivation(userId, teamId, schedule.id, "create");
  const current = await prisma.schedule.findUniqueOrThrow({ where: { id: schedule.id } });
  return {
    ...current,
    /** Set when the policy holds its runs: it stays paused until approved. */
    approval: activation.status === "pending" ? activation.approval : null,
  };
}

/**
 * Pauses or resumes a schedule. Resuming is activation: when the policy
 * would hold its runs it stays paused and the returned approval names the
 * request another member must approve.
 */
export async function setScheduleStatus(
  userId: string,
  teamId: string,
  scheduleId: string,
  status: ScheduleStatus,
): Promise<{ approval: HeldForApprovalView | null }> {
  const schedule = await prisma.schedule.findFirst({
    where: { id: scheduleId, teamId },
  });
  if (!schedule) throw new ScheduleError("Schedule not found");

  let approval: HeldForApprovalView | null = null;
  if (status === ScheduleStatus.ACTIVE) {
    const { requestScheduleActivation } = await import(
      "@/server/modules/approvals/approval.service"
    );
    const activation = await requestScheduleActivation(userId, teamId, scheduleId, "resume");
    approval = activation.status === "pending" ? activation.approval : null;
  } else {
    // A manual pause also abandons a wait for approval: approving a schedule
    // someone paused would silently turn it back on.
    await prisma.schedule.update({
      where: { id: scheduleId },
      data: { status: ScheduleStatus.PAUSED, nextRunAt: null, pausedReason: null, pendingApprovalId: null },
    });
    if (schedule.pendingApprovalId) {
      const { withdrawScheduleRequest } = await import("@/server/modules/approvals/approval.service");
      await withdrawScheduleRequest(userId, teamId, schedule.pendingApprovalId);
    }
  }

  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.SCHEDULE_UPDATED,
      targetType: "schedule",
      targetId: scheduleId,
      metadata: {
        name: schedule.name,
        status: approval ? "PENDING_APPROVAL" : status,
        ...(approval ? { approvalRequestId: approval.requestId } : {}),
      },
    },
  });
  return { approval };
}

/** A held activation, as returned to the dashboard. */
export interface HeldForApprovalView {
  requestId: string;
  expiresAt: string;
  reasons: string[];
}

export async function deleteSchedule(
  userId: string,
  teamId: string,
  scheduleId: string,
) {
  const schedule = await prisma.schedule.findFirst({
    where: { id: scheduleId, teamId },
  });
  if (!schedule) throw new ScheduleError("Schedule not found");

  await prisma.schedule.delete({ where: { id: scheduleId } });
  if (schedule.pendingApprovalId) {
    const { withdrawScheduleRequest } = await import("@/server/modules/approvals/approval.service");
    await withdrawScheduleRequest(userId, teamId, schedule.pendingApprovalId);
  }
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.SCHEDULE_DELETED,
      targetType: "schedule",
      targetId: scheduleId,
      metadata: { name: schedule.name },
    },
  });
}

/**
 * Pauses a schedule a run found no longer allowed: recorded on the schedule
 * (shown on the page), audited as SCHEDULE_PAUSED, and sent to the team's
 * alert channels. Resuming goes through activation again.
 */
async function pauseSchedule(
  schedule: { id: string; teamId: string; userId: string; name: string; command: string },
  problem: string,
  now: Date,
) {
  const reason = `Paused before a run: ${problem}`.slice(0, 300);
  const { count } = await prisma.schedule.updateMany({
    where: { id: schedule.id, status: ScheduleStatus.ACTIVE },
    data: {
      status: ScheduleStatus.PAUSED,
      nextRunAt: null,
      pausedReason: reason,
      lastRunAt: now,
      lastStatus: `paused: ${problem}`.slice(0, 200),
    },
  });
  if (count !== 1) return;
  await prisma.auditLog.create({
    data: {
      // Attributed to nobody: the server paused it. The creator is in metadata.
      userId: null,
      teamId: schedule.teamId,
      action: AuditAction.SCHEDULE_PAUSED,
      targetType: "schedule",
      targetId: schedule.id,
      metadata: { name: schedule.name, command: schedule.command, reason: problem, createdBy: schedule.userId },
    },
  });
  log.warn("schedule paused", { id: schedule.id, reason: problem });
  try {
    const { sendTeamNotification } = await import("@/server/modules/alerts/alert.service");
    await sendTeamNotification(schedule.teamId, {
      text: `Zenstier: schedule "${schedule.name}" was paused instead of running: ${problem}.`,
      structured: { type: "schedule.paused", scheduleId: schedule.id, name: schedule.name, reason: problem },
    });
  } catch (err) {
    log.warn("schedule pause notification failed", { id: schedule.id, error: String(err) });
  }
}

/**
 * Claims and runs every schedule that is due.
 *
 * `nextRunAt` is advanced inside a conditional update, so two workers racing
 * can never both dispatch the same occurrence: the loser's update matches zero
 * rows and it skips.
 *
 * A missed window is not replayed. If the worker was down for six hours, a
 * five-minute job runs once on recovery rather than seventy-two times — which
 * for a command that restarts services is the only safe reading.
 *
 * Before each run the creator and the approval are re-checked
 * (`scheduleRunProblem`); a schedule that fails is paused, not run.
 *
 * A `maintenanceOnly` schedule runs only on the targets that are inside a
 * maintenance window at the due time; the others are left out of that run.
 * With none inside, the run is skipped and recorded (SCHEDULE_RUN_SKIPPED),
 * and, as with any missed run, it is not replayed when a window opens.
 */
export async function runDueSchedules(now: Date = new Date()): Promise<number> {
  const due = await prisma.schedule.findMany({
    where: {
      status: ScheduleStatus.ACTIVE,
      nextRunAt: { lte: now },
    },
    take: 50,
  });

  let dispatched = 0;
  const maintenance = new MaintenanceLookup(now);

  const { scheduleRunProblem } = await import("@/server/modules/approvals/approval.service");

  for (const schedule of due) {
    const claimed = await prisma.schedule.updateMany({
      where: { id: schedule.id, nextRunAt: schedule.nextRunAt },
      data: { nextRunAt: nextRun(schedule.cron, now) },
    });
    if (claimed.count === 0) continue; // another worker took it

    // Runs execute as the creator, unattended: re-check that they still may,
    // and that the approval (if the policy needs one) still covers the
    // current targets. Pausing rather than skipping makes someone look.
    const problem = await scheduleRunProblem(schedule);
    if (problem) {
      await pauseSchedule(schedule, problem, now);
      continue;
    }

    let inWindow: string[] | null = null;
    let outsideWindow = 0;
    if (schedule.maintenanceOnly) {
      const targets = await prisma.device.findMany({
        where: {
          teamId: schedule.teamId,
          ...(schedule.groupId ? { groupId: schedule.groupId } : { deviceId: { in: schedule.deviceIds } }),
        },
        select: { id: true, deviceId: true, groupId: true },
      });
      inWindow = [];
      for (const d of targets) {
        if ((await maintenance.active(schedule.teamId, d)).length > 0) inWindow.push(d.deviceId);
      }
      outsideWindow = targets.length - inWindow.length;
      if (inWindow.length === 0) {
        await prisma.schedule.update({
          where: { id: schedule.id },
          data: {
            lastRunAt: now,
            lastStatus: `skipped: ${targets.length === 0 ? "no target devices" : "no target device is in a maintenance window"}`,
          },
        });
        await prisma.auditLog.create({
          data: {
            userId: schedule.userId,
            teamId: schedule.teamId,
            action: AuditAction.SCHEDULE_RUN_SKIPPED,
            targetType: "schedule",
            targetId: schedule.id,
            metadata: { name: schedule.name, reason: "outside maintenance window", devices: targets.length },
          },
        });
        log.info("schedule skipped outside maintenance window", { id: schedule.id });
        continue;
      }
    }

    try {
      const { dispatchCommand } = await import(
        "@/server/modules/commands/command.service"
      );
      // A patch schedule builds its install command per package manager at
      // run time; `command` is only its label.
      const result = schedule.patchScope
        ? await (
            await import("@/server/modules/patches/patch.service")
          ).runPatchSchedule(schedule, inWindow)
        : await dispatchCommand(
            schedule.userId,
            schedule.teamId,
            {
              command: schedule.command,
              // Explicit ids alongside the group restrict a maintenance-only
              // run to the members inside a window.
              deviceIds: inWindow ?? (schedule.groupId ? [] : schedule.deviceIds),
              groupId: schedule.groupId,
              timeoutMs: schedule.timeoutMs,
              useBroadcastTopic: false,
            },
            { scheduleId: schedule.id },
          );

      await prisma.schedule.update({
        where: { id: schedule.id },
        data: {
          lastRunAt: now,
          lastStatus: `dispatched to ${result.dispatched.length} device(s)${outsideWindow ? `, ${outsideWindow} outside a maintenance window` : ""}`,
          runCount: { increment: 1 },
        },
      });
      await prisma.auditLog.create({
        data: {
          userId: schedule.userId,
          teamId: schedule.teamId,
          action: AuditAction.SCHEDULE_RAN,
          targetType: "schedule",
          targetId: schedule.id,
          metadata: {
            name: schedule.name,
            devices: result.dispatched.length,
            skipped: result.skipped.length,
            ...(schedule.maintenanceOnly ? { outsideWindow } : {}),
          },
        },
      });
      dispatched += 1;
      log.info("schedule ran", {
        id: schedule.id,
        name: schedule.name,
        devices: result.dispatched.length,
      });
    } catch (err) {
      // A schedule whose devices are all offline is a normal outcome, not a
      // reason to stop scheduling it.
      await prisma.schedule.update({
        where: { id: schedule.id },
        data: {
          lastRunAt: now,
          lastStatus: `failed: ${(err as Error).message}`.slice(0, 200),
        },
      });
      log.warn("schedule failed", {
        id: schedule.id,
        error: String(err),
      });
    }
  }

  return dispatched;
}
