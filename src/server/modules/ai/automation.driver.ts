import "server-only";
import { AiRunStatus, ScheduleStatus } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { nextRun } from "@/server/modules/schedules/schedule.service";
import { isAbandoned, planTaskRun, startDecision } from "./automation-policy";
import { MAX_QUEUE_AGE_MS, runInvestigation } from "./investigation.service";
import { executeTaskRun } from "./task.service";

const log = logger.child({ module: "ai-automation" });

/**
 * The worker's ai_automation timer: starts queued alert investigations and
 * due scheduled tasks, at most AI_AUTOMATION_CONCURRENCY at once.
 *
 * A tick only claims and launches; the runs continue in the background (a
 * turn can take minutes), so the timer stays responsive and its heartbeat
 * honest. Claims are conditional updates, as for schedules, so a second
 * worker cannot run the same item. Runs interrupted by a restart are marked
 * failed once they are certainly dead (past the turn deadline).
 */

let inFlight = 0;
const running = new Set<Promise<void>>();
let lastPrune = 0;

const RETENTION_MS = 90 * 24 * 3_600_000;

function launch(label: string, job: () => Promise<void>) {
  inFlight++;
  const p: Promise<void> = job()
    .catch((err) => log.error("ai automation run failed", { label, error: String(err) }))
    .finally(() => {
      inFlight--;
      running.delete(p);
    });
  running.add(p);
}

export function aiAutomationInFlight(): number {
  return inFlight;
}

/** Waits for every launched run (tests, and graceful shutdown). */
export async function drainAiAutomation(): Promise<void> {
  while (running.size) await Promise.allSettled([...running]);
}

async function recoverAbandoned(now: Date) {
  const turnMs = env.AI_TURN_TIMEOUT_SEC * 1000;
  const cutoff = new Date(now.getTime() - turnMs - 60_000);
  const reason = "Interrupted: the worker stopped during the run";
  const [inv, runs] = await Promise.all([
    prisma.aiInvestigation.findMany({ where: { status: AiRunStatus.RUNNING, startedAt: { lt: cutoff } }, select: { id: true, startedAt: true }, take: 100 }),
    prisma.aiTaskRun.findMany({ where: { status: AiRunStatus.RUNNING, startedAt: { lt: cutoff } }, select: { id: true, startedAt: true }, take: 100 }),
  ]);
  const deadInv = inv.filter((r) => isAbandoned(r.startedAt, now, turnMs)).map((r) => r.id);
  const deadRuns = runs.filter((r) => isAbandoned(r.startedAt, now, turnMs)).map((r) => r.id);
  if (deadInv.length) {
    await prisma.aiInvestigation.updateMany({
      where: { id: { in: deadInv }, status: AiRunStatus.RUNNING },
      data: { status: AiRunStatus.FAILED, reason, finishedAt: now },
    });
  }
  if (deadRuns.length) {
    await prisma.aiTaskRun.updateMany({
      where: { id: { in: deadRuns }, status: AiRunStatus.RUNNING },
      data: { status: AiRunStatus.FAILED, reason, finishedAt: now },
    });
  }
}

async function prune(now: Date) {
  const before = new Date(now.getTime() - RETENTION_MS);
  await prisma.aiInvestigation.deleteMany({ where: { createdAt: { lt: before }, status: { notIn: [AiRunStatus.QUEUED, AiRunStatus.RUNNING] } } });
}

export async function runAiAutomation(now: Date = new Date()): Promise<{ investigations: number; tasks: number }> {
  const max = env.AI_AUTOMATION_CONCURRENCY;
  await recoverAbandoned(now);
  if (now.getTime() - lastPrune > 3_600_000) {
    lastPrune = now.getTime();
    await prune(now);
  }

  // Incidents first: an investigation is only useful while the alert is fresh.
  let investigations = 0;
  for (let guard = 0; guard < 50 && inFlight < max; guard++) {
    const next = await prisma.aiInvestigation.findFirst({
      where: { status: AiRunStatus.QUEUED },
      orderBy: { createdAt: "asc" },
      select: { id: true, createdAt: true },
    });
    if (!next) break;
    const decision = startDecision({ inFlight, maxInFlight: max, queuedAt: next.createdAt, now, maxQueueAgeMs: MAX_QUEUE_AGE_MS });
    if (decision === "wait") break;
    if (decision === "expire") {
      await prisma.aiInvestigation.updateMany({
        where: { id: next.id, status: AiRunStatus.QUEUED },
        data: { status: AiRunStatus.SKIPPED, reason: "Expired: waited too long for a free slot", finishedAt: now },
      });
      continue;
    }
    const { count } = await prisma.aiInvestigation.updateMany({
      where: { id: next.id, status: AiRunStatus.QUEUED },
      data: { status: AiRunStatus.RUNNING, startedAt: now },
    });
    if (count === 0) continue;
    investigations++;
    launch(`investigation ${next.id}`, () => runInvestigation(next.id));
  }
  // Stale ones are dropped even while every slot is busy.
  await prisma.aiInvestigation.updateMany({
    where: { status: AiRunStatus.QUEUED, createdAt: { lt: new Date(now.getTime() - MAX_QUEUE_AGE_MS) } },
    data: { status: AiRunStatus.SKIPPED, reason: "Expired: waited too long for a free slot", finishedAt: now },
  });

  let tasks = 0;
  if (inFlight < max) {
    const due = await prisma.aiTask.findMany({
      where: {
        OR: [
          { status: ScheduleStatus.ACTIVE, nextRunAt: { lte: now } },
          { manualRunRequestedAt: { not: null } },
        ],
      },
      orderBy: { nextRunAt: "asc" },
      take: 20,
    });
    for (const task of due) {
      if (inFlight >= max) break; // still due next tick; the slot is computed from then
      let plan;
      try {
        plan = planTaskRun(task, now, nextRun);
      } catch (err) {
        await prisma.aiTask.update({
          where: { id: task.id },
          data: { status: ScheduleStatus.PAUSED, nextRunAt: null, manualRunRequestedAt: null, pausedReason: `Invalid schedule: ${(err as Error).message}`.slice(0, 300) },
        });
        continue;
      }
      if (!plan.run) continue;
      const { count } = await prisma.aiTask.updateMany({
        where: { id: task.id, nextRunAt: task.nextRunAt, manualRunRequestedAt: task.manualRunRequestedAt },
        // A "Run now" that coincides with a slot is served by that run.
        data: { manualRunRequestedAt: null, ...(plan.trigger === "schedule" ? { nextRunAt: plan.nextRunAt } : {}) },
      });
      if (count === 0) continue;
      const run = await prisma.aiTaskRun.create({
        data: { taskId: task.id, teamId: task.teamId, userId: task.userId, trigger: plan.trigger, startedAt: now },
      });
      tasks++;
      launch(`task ${task.id}`, () => executeTaskRun(task.id, run.id));
    }
  }

  if (investigations || tasks) log.info("ai automation started runs", { investigations, tasks, inFlight });
  return { investigations, tasks };
}
