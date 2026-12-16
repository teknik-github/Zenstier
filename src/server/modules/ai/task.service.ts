import "server-only";
import type { Prisma } from "@/generated/prisma/client";
import { AiRunStatus, AuditAction, ScheduleStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { assertPublicUrl, BlockedUrlError } from "@/server/infrastructure/net/safe-fetch";
import { sendTeamNotification } from "@/server/modules/alerts/alert.service";
import { nextRun, ScheduleError } from "@/server/modules/schedules/schedule.service";
import type { Permission } from "@/server/modules/teams/permissions";
import { loadAgentActor } from "./agent.service";
import { formatAiNotification, runAsDecision, shouldPauseTask } from "./automation-policy";
import { dashboardLink, runUnattended } from "./automation.service";
import { AiError } from "./provider";

const log = logger.child({ module: "ai-tasks" });

/**
 * Scheduled AI tasks ("every morning summarise fleet health"): a prompt the
 * agent runs on a cron schedule, as the member who created it.
 *
 * Timing follows command schedules (schedule.service.ts): five-field cron in
 * UTC, `nextRunAt` claimed by a conditional update, and a missed window is
 * not replayed. The worker's ai_automation timer runs due tasks within the
 * shared concurrency limit.
 *
 * The creator's permissions scope every run, re-read at run time; a creator
 * who left or lost ai:use pauses the task (recorded on the task and in the
 * audit log) instead of failing every slot. Because a task borrows its
 * creator's identity, only the creator edits it or asks for a run now; any
 * member with ai:automate may pause, resume (if the creator still qualifies)
 * or delete it. Results are stored, and optionally sent to the team's alert
 * channels (or the task's own webhook), labelled as AI output. Proposals
 * from a run never run on their own.
 */

export class AiTaskError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AiTaskError";
  }
}

export interface TaskActor {
  userId: string;
  teamId: string;
  permissions: ReadonlySet<Permission>;
}

export interface TaskInput {
  name: string;
  prompt: string;
  cron: string;
  deviceIds: string[];
  notify: boolean;
  webhookUrl?: string | null;
}

export const MAX_TASKS_PER_TEAM = 50;
const RUNS_KEPT_PER_TASK = 100;

function requireAutomate(actor: TaskActor) {
  if (!actor.permissions.has("ai:automate") || !actor.permissions.has("ai:use")) {
    throw new AiTaskError("Scheduled AI tasks need the Automate the assistant and Use the AI console permissions");
  }
}

function computeNext(cron: string, after = new Date()): Date {
  try {
    return nextRun(cron, after);
  } catch (err) {
    throw new AiTaskError(err instanceof ScheduleError ? err.message : "Invalid cron expression");
  }
}

async function validate(teamId: string, input: TaskInput) {
  const name = input.name.replace(/\s+/g, " ").trim();
  const prompt = input.prompt.trim();
  if (!name) throw new AiTaskError("Name is required");
  if (name.length > 80) throw new AiTaskError("Names are limited to 80 characters");
  if (prompt.length < 10) throw new AiTaskError("Write what the assistant should do (at least 10 characters)");
  if (prompt.length > 4000) throw new AiTaskError("Prompts are limited to 4000 characters");
  const cron = input.cron.trim();
  const next = computeNext(cron);
  const deviceIds = [...new Set(input.deviceIds)].slice(0, 100);
  if (deviceIds.length) {
    const owned = await prisma.device.count({ where: { teamId, deviceId: { in: deviceIds } } });
    if (owned !== deviceIds.length) throw new AiTaskError("One or more devices are not in this team");
  }
  const webhookUrl = input.webhookUrl?.trim() || null;
  if (webhookUrl) {
    try {
      await assertPublicUrl(webhookUrl);
    } catch (err) {
      throw new AiTaskError(err instanceof BlockedUrlError ? err.message : "That webhook URL could not be validated");
    }
  }
  return { name, prompt, cron, next, deviceIds, webhookUrl, notify: input.notify || Boolean(webhookUrl) };
}

async function audit(actor: { userId: string | null; teamId: string }, action: AuditAction, taskId: string, metadata: Prisma.InputJsonObject) {
  await prisma.auditLog.create({
    data: { userId: actor.userId, teamId: actor.teamId, action, targetType: "ai_task", targetId: taskId, metadata },
  });
}

async function findTask(teamId: string, id: string) {
  const task = await prisma.aiTask.findFirst({ where: { id, teamId } });
  if (!task) throw new AiTaskError("Task not found");
  return task;
}

export async function listTasks(teamId: string) {
  return prisma.aiTask.findMany({
    where: { teamId },
    orderBy: [{ status: "asc" }, { name: "asc" }],
    include: {
      user: { select: { name: true, email: true } },
      runs: { orderBy: { startedAt: "desc" }, take: 10 },
    },
  });
}

export async function createTask(actor: TaskActor, input: TaskInput) {
  requireAutomate(actor);
  const v = await validate(actor.teamId, input);
  const count = await prisma.aiTask.count({ where: { teamId: actor.teamId } });
  if (count >= MAX_TASKS_PER_TEAM) throw new AiTaskError(`A team can have at most ${MAX_TASKS_PER_TEAM} AI tasks`);
  const task = await prisma.aiTask.create({
    data: {
      teamId: actor.teamId,
      userId: actor.userId,
      name: v.name,
      prompt: v.prompt,
      cron: v.cron,
      deviceIds: v.deviceIds,
      notify: v.notify,
      webhookUrl: v.webhookUrl,
      nextRunAt: v.next,
    },
  });
  await audit(actor, AuditAction.AI_TASK_CREATED, task.id, { name: v.name, cron: v.cron, prompt: v.prompt.slice(0, 300), notify: v.notify });
  log.info("ai task created", { id: task.id, cron: v.cron });
  return task;
}

/** Only the creator: an edit by anyone else would make the task run their words as the creator. */
export async function updateTask(actor: TaskActor, id: string, input: TaskInput) {
  requireAutomate(actor);
  const task = await findTask(actor.teamId, id);
  if (task.userId !== actor.userId) throw new AiTaskError("Only the member who created a task can edit it; it runs as them");
  const v = await validate(actor.teamId, input);
  await prisma.aiTask.update({
    where: { id },
    data: {
      name: v.name,
      prompt: v.prompt,
      cron: v.cron,
      deviceIds: v.deviceIds,
      notify: v.notify,
      webhookUrl: v.webhookUrl,
      nextRunAt: task.status === ScheduleStatus.ACTIVE ? v.next : null,
    },
  });
  await audit(actor, AuditAction.AI_TASK_UPDATED, id, { name: v.name, cron: v.cron, prompt: v.prompt.slice(0, 300), edited: true });
}

export async function setTaskStatus(actor: TaskActor, id: string, status: ScheduleStatus) {
  if (!actor.permissions.has("ai:automate")) throw new AiTaskError("Your role cannot manage AI tasks");
  const task = await findTask(actor.teamId, id);
  if (status === ScheduleStatus.ACTIVE) {
    // Resuming re-lends the creator's identity, so check it still qualifies.
    const membership = await prisma.teamMember.findFirst({
      where: { userId: task.userId, teamId: task.teamId },
      select: { role: { select: { permissions: true } } },
    });
    const identity = runAsDecision(task.userId, membership ? { permissions: membership.role.permissions } : null);
    if (!identity.ok) throw new AiTaskError(identity.message);
  }
  await prisma.aiTask.update({
    where: { id },
    data: {
      status,
      // Resuming does not replay the slots missed while paused.
      nextRunAt: status === ScheduleStatus.ACTIVE ? computeNext(task.cron) : null,
      pausedReason: null,
    },
  });
  await audit(actor, AuditAction.AI_TASK_UPDATED, id, { name: task.name, status });
}

export async function deleteTask(actor: TaskActor, id: string) {
  if (!actor.permissions.has("ai:automate")) throw new AiTaskError("Your role cannot manage AI tasks");
  const task = await findTask(actor.teamId, id);
  await prisma.aiTask.delete({ where: { id } });
  await audit(actor, AuditAction.AI_TASK_DELETED, id, { name: task.name });
}

/** Queues a one-off run for the worker (within ~30s). Creator only, like edits. */
export async function requestRunNow(actor: TaskActor, id: string) {
  requireAutomate(actor);
  const task = await findTask(actor.teamId, id);
  if (task.userId !== actor.userId) throw new AiTaskError("Only the member who created a task can run it on demand; it runs as them");
  const running = await prisma.aiTaskRun.count({ where: { taskId: id, status: AiRunStatus.RUNNING } });
  if (running > 0 || task.manualRunRequestedAt) throw new AiTaskError("This task is already running or about to");
  await prisma.aiTask.update({ where: { id }, data: { manualRunRequestedAt: new Date() } });
  await audit(actor, AuditAction.AI_TASK_UPDATED, id, { name: task.name, runRequested: true });
}

function taskPrompt(task: { name: string; prompt: string }, creator: string): string {
  return [
    `This is the scheduled task "${task.name}", running automatically; nobody is watching this conversation. ${creator} wrote the task as follows:`,
    task.prompt,
    "Use your read-only tools, then answer with a concise report. Propose commands only as suggestions; none will run unless a person reviews and runs it.",
  ].join("\n\n");
}

async function pauseTask(task: { id: string; teamId: string; userId: string; name: string }, reason: string) {
  await prisma.aiTask.update({
    where: { id: task.id },
    data: { status: ScheduleStatus.PAUSED, nextRunAt: null, pausedReason: reason.slice(0, 300) },
  });
  await audit({ userId: null, teamId: task.teamId }, AuditAction.AI_TASK_UPDATED, task.id, {
    name: task.name,
    status: ScheduleStatus.PAUSED,
    paused: true,
    reason: reason.slice(0, 300),
  });
  log.warn("ai task paused", { id: task.id, reason });
}

/** Runs one claimed run (status RUNNING) of a task. Called by the worker driver. */
export async function executeTaskRun(taskId: string, runId: string): Promise<void> {
  const task = await prisma.aiTask.findUnique({
    where: { id: taskId },
    include: { user: { select: { email: true } } },
  });
  const finishRun = (data: Prisma.AiTaskRunUpdateManyMutationInput) =>
    prisma.aiTaskRun.updateMany({ where: { id: runId, status: AiRunStatus.RUNNING }, data: { ...data, finishedAt: new Date() } });
  if (!task) {
    await finishRun({ status: AiRunStatus.FAILED, reason: "The task was deleted" });
    return;
  }
  const run = await prisma.aiTaskRun.findUnique({ where: { id: runId }, select: { trigger: true } });

  const finishTask = async (status: string) =>
    prisma.aiTask.update({
      where: { id: task.id },
      data: { lastRunAt: new Date(), lastStatus: status.slice(0, 200), runCount: { increment: 1 } },
    });

  const membership = await prisma.teamMember.findFirst({
    where: { userId: task.userId, teamId: task.teamId },
    select: { role: { select: { permissions: true } } },
  });
  const identity = runAsDecision(task.userId, membership ? { permissions: membership.role.permissions } : null);
  if (!identity.ok) {
    await finishRun({ status: AiRunStatus.SKIPPED, reason: identity.message });
    await finishTask(`skipped: ${identity.message}`);
    if (shouldPauseTask(identity.reason)) await pauseTask(task, identity.message);
    await audit({ userId: task.userId, teamId: task.teamId }, AuditAction.AI_TASK_RUN, task.id, {
      name: task.name,
      status: "skipped",
      reason: identity.reason,
    });
    return;
  }

  let actor;
  try {
    actor = await loadAgentActor(task.userId, task.teamId);
  } catch (err) {
    if (!(err instanceof AiError)) throw err;
    await finishRun({ status: AiRunStatus.SKIPPED, reason: err.message });
    await pauseTask(task, err.message);
    return;
  }

  const result = await runUnattended({
    actor,
    message: taskPrompt(task, task.user.email),
    title: `Task: ${task.name}`,
    channel: "task",
    deviceIds: task.deviceIds,
  });
  const status =
    result.status === "succeeded" ? AiRunStatus.SUCCEEDED : result.status === "skipped" ? AiRunStatus.SKIPPED : AiRunStatus.FAILED;

  await finishRun({
    status,
    reason: result.reason?.slice(0, 500) ?? null,
    sessionId: result.sessionId,
    output: result.text.slice(0, 20_000),
    proposals: result.proposals.length,
    promptTokens: result.promptTokens,
    completionTokens: result.completionTokens,
  });
  await finishTask(status === AiRunStatus.SUCCEEDED ? "succeeded" : `${status.toLowerCase()}: ${result.reason ?? ""}`);
  if (status === AiRunStatus.SKIPPED && result.reasonCode && shouldPauseTask(result.reasonCode)) {
    await pauseTask(task, result.reason ?? "The creator can no longer use the assistant");
  }
  await audit({ userId: task.userId, teamId: task.teamId }, AuditAction.AI_TASK_RUN, task.id, {
    name: task.name,
    status: status.toLowerCase(),
    trigger: run?.trigger ?? "schedule",
    proposals: result.proposals.length,
    ...(result.sessionId ? { sessionId: result.sessionId } : {}),
    ...(result.reasonCode ? { reason: result.reasonCode } : {}),
  });

  if (status === AiRunStatus.SUCCEEDED && task.notify) {
    const sent = await sendTeamNotification(task.teamId, {
      webhookUrl: task.webhookUrl,
      text: formatAiNotification({
        heading: `AI task "${task.name}"`,
        body: result.text,
        proposals: result.proposals.map((p) => p.command),
        link: dashboardLink(`/dashboard/ai/tasks#task-${task.id}`),
      }),
      structured: {
        type: "ai_task",
        aiGenerated: true,
        taskId: task.id,
        runId,
        task: task.name,
        proposedCommands: result.proposals.length,
      },
    });
    if (sent.webhook || sent.telegram) {
      await prisma.aiTaskRun.update({ where: { id: runId }, data: { delivered: true } });
    }
  }

  // Bounded history per task.
  const old = await prisma.aiTaskRun.findMany({
    where: { taskId: task.id },
    orderBy: { startedAt: "desc" },
    skip: RUNS_KEPT_PER_TASK,
    select: { id: true },
  });
  if (old.length) await prisma.aiTaskRun.deleteMany({ where: { id: { in: old.map((r) => r.id) } } });
}
