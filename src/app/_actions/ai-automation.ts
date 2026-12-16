"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { ScheduleStatus } from "@/generated/prisma/enums";
import { requirePermission } from "@/server/modules/teams/context";
import { InvestigationError, setRuleInvestigation } from "@/server/modules/ai/investigation.service";
import {
  AiTaskError,
  createTask,
  deleteTask,
  requestRunNow,
  setTaskStatus,
  updateTask,
} from "@/server/modules/ai/task.service";
import {
  acceptDraft,
  createRunbook,
  deleteRunbook,
  rejectDraft,
  RunbookError,
  updateRunbook,
} from "@/server/modules/ai/runbook.service";
import type { Permission } from "@/server/modules/teams/permissions";

/*
 * Alert investigations, scheduled AI tasks and runbooks. Every action
 * authorises itself (Server Actions are reachable by direct POST) and passes
 * the caller's team and permissions to the service, which scopes every query
 * by team and re-checks the finer rules (creator-only edits, run-as).
 */

export type AutomationResult = { ok: true } | { ok: false; error: string };

function fail(err: unknown): { ok: false; error: string } {
  if (err instanceof z.ZodError) return { ok: false, error: err.issues[0]?.message ?? "Invalid input" };
  if (err instanceof RunbookError || err instanceof AiTaskError || err instanceof InvestigationError) {
    return { ok: false, error: err.message };
  }
  if (err instanceof Error && err.name === "ForbiddenError") {
    return { ok: false, error: "You do not have permission to do that" };
  }
  throw err;
}

async function actorFor(permission: Permission) {
  const ctx = await requirePermission(permission);
  return { ctx, actor: { userId: ctx.user.id, teamId: ctx.team.id, permissions: ctx.permissions } };
}

const id = z.string().min(1).max(64);

// ── alert investigations ────────────────────────────────────────────────────

export async function setRuleInvestigationAction(ruleId: string, enabled: boolean): Promise<AutomationResult> {
  try {
    // Same gate as editing the rule; turning it on also needs ai:automate,
    // checked in the service, and makes the caller the run-as member.
    const { actor } = await actorFor("device:update");
    await setRuleInvestigation(actor, id.parse(ruleId), z.boolean().parse(enabled));
    revalidatePath("/dashboard/alerts");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

// ── scheduled tasks ─────────────────────────────────────────────────────────

const taskSchema = z.object({
  name: z.string().trim().min(1, "Name is required").max(80),
  prompt: z.string().trim().min(10, "Write what the assistant should do").max(4000),
  cron: z.string().trim().min(1, "Schedule is required").max(100),
  deviceIds: z.array(z.string().min(1).max(100)).max(100),
  notify: z.boolean(),
  webhookUrl: z.string().trim().max(500).nullable(),
});
export type TaskForm = z.input<typeof taskSchema>;

export async function saveAiTaskAction(taskId: string | null, form: TaskForm): Promise<AutomationResult> {
  try {
    const { actor } = await actorFor("ai:automate");
    const input = taskSchema.parse(form);
    if (taskId) await updateTask(actor, id.parse(taskId), input);
    else await createTask(actor, input);
    revalidatePath("/dashboard/ai/tasks");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function setAiTaskStatusAction(taskId: string, active: boolean): Promise<AutomationResult> {
  try {
    const { actor } = await actorFor("ai:automate");
    await setTaskStatus(actor, id.parse(taskId), active ? ScheduleStatus.ACTIVE : ScheduleStatus.PAUSED);
    revalidatePath("/dashboard/ai/tasks");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function deleteAiTaskAction(taskId: string): Promise<AutomationResult> {
  try {
    const { actor } = await actorFor("ai:automate");
    await deleteTask(actor, id.parse(taskId));
    revalidatePath("/dashboard/ai/tasks");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function runAiTaskNowAction(taskId: string): Promise<AutomationResult> {
  try {
    const { actor } = await actorFor("ai:automate");
    await requestRunNow(actor, id.parse(taskId));
    revalidatePath("/dashboard/ai/tasks");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

// ── runbooks ────────────────────────────────────────────────────────────────

const runbookSchema = z.object({
  title: z.string().max(200),
  whenToUse: z.string().max(2000),
  steps: z.string().max(40_000),
  tags: z.array(z.string().max(64)).max(20),
  scriptIds: z.array(z.string().min(1).max(64)).max(20),
});
export type RunbookForm = z.input<typeof runbookSchema>;

export async function createRunbookAction(form: RunbookForm): Promise<AutomationResult & { id?: string }> {
  try {
    const { actor } = await actorFor("ai:manage_runbooks");
    const runbook = await createRunbook(actor, runbookSchema.parse(form));
    revalidatePath("/dashboard/ai/runbooks");
    return { ok: true, id: runbook.id };
  } catch (err) {
    return fail(err);
  }
}

export async function updateRunbookAction(
  runbookId: string,
  form: RunbookForm & { expectedVersion: number; changeNote?: string },
): Promise<AutomationResult> {
  try {
    const { actor } = await actorFor("ai:manage_runbooks");
    const input = runbookSchema
      .extend({ expectedVersion: z.number().int().min(1), changeNote: z.string().max(500).optional() })
      .parse(form);
    await updateRunbook(actor, id.parse(runbookId), input);
    revalidatePath("/dashboard/ai/runbooks");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function deleteRunbookAction(runbookId: string): Promise<AutomationResult> {
  try {
    const { actor } = await actorFor("ai:manage_runbooks");
    await deleteRunbook(actor, id.parse(runbookId));
    revalidatePath("/dashboard/ai/runbooks");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function acceptRunbookDraftAction(draftId: string, edits?: RunbookForm): Promise<AutomationResult> {
  try {
    const { actor } = await actorFor("ai:manage_runbooks");
    await acceptDraft(actor, id.parse(draftId), edits ? runbookSchema.parse(edits) : undefined);
    revalidatePath("/dashboard/ai/runbooks");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function rejectRunbookDraftAction(draftId: string, note?: string): Promise<AutomationResult> {
  try {
    const { actor } = await actorFor("ai:manage_runbooks");
    await rejectDraft(actor, id.parse(draftId), z.string().max(500).optional().parse(note));
    revalidatePath("/dashboard/ai/runbooks");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}
