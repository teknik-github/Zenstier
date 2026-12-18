"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { ScheduleStatus } from "@/generated/prisma/enums";
import { requirePermission } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";
import { PATCH_SCOPES } from "@/server/modules/patches/patch-commands";

const log = logger.child({ module: "patch-actions" });

export interface PatchRunResult {
  ok: boolean;
  error?: string;
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
  batches: { batchId: string; packageManager: string; devices: number }[];
}

const patchSchema = z
  .object({
    scope: z.enum(PATCH_SCOPES),
    deviceIds: z.array(z.string().min(1).max(128)).max(500).default([]),
    groupId: z.string().min(1).max(64).nullable().optional(),
  })
  .refine((v) => v.deviceIds.length > 0 || v.groupId, {
    message: "Select at least one device or a group",
  });

/**
 * Installs updates on the selected devices. The install command is built on
 * the server from each device's package manager; the client only picks the
 * scope and the targets.
 */
export async function patchDevicesAction(
  scope: string,
  target: { deviceIds?: string[]; groupId?: string | null },
): Promise<PatchRunResult> {
  const ctx = await requirePermission("device:patch");
  const empty = { dispatched: [], skipped: [], batches: [] };

  const parsed = patchSchema.safeParse({ scope, ...target });
  if (!parsed.success) {
    return { ok: false, error: parsed.error.issues[0]?.message ?? "Invalid input", ...empty };
  }

  const { dispatchPatch } = await import("@/server/modules/patches/patch.service");
  try {
    const result = await dispatchPatch(ctx.user.id, ctx.team.id, parsed.data.scope, {
      deviceIds: parsed.data.deviceIds,
      groupId: parsed.data.groupId ?? null,
    });
    revalidatePath("/dashboard/patches");
    return { ok: true, ...result };
  } catch (err) {
    log.warn("patch run rejected", { error: String(err) });
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Patch run failed",
      ...empty,
    };
  }
}

// ── Patch schedules ──────────────────────────────────────────────────────────

export interface PatchScheduleState {
  ok?: boolean;
  error?: string;
  preview?: string;
  /** Set when the policy holds patch runs: the schedule waits for approval. */
  approval?: { requestId: string; expiresAt: string; reasons: string[] };
}

function fail(err: unknown): PatchScheduleState {
  if (
    err instanceof Error &&
    (err.name === "ScheduleError" || err.name === "PatchError" || err.name === "ApprovalError")
  ) {
    return { error: err.message };
  }
  if (err instanceof Error && err.name === "ForbiddenError") {
    return { error: "You do not have permission to do that" };
  }
  throw err;
}


const scheduleSchema = z
  .object({
    name: z.string().trim().min(1, "Name is required").max(80),
    cron: z.string().trim().min(1, "Cron expression is required").max(120),
    scope: z.enum(PATCH_SCOPES),
    groupId: z.string().min(1).max(64).nullable(),
    deviceIds: z.array(z.string().min(1).max(128)).max(500).default([]),
    maintenanceOnly: z.boolean().default(false),
  })
  .refine((v) => v.groupId || v.deviceIds.length > 0, {
    message: "Pick at least one device, or a group",
  });

export async function createPatchScheduleAction(
  _prev: PatchScheduleState,
  formData: FormData,
): Promise<PatchScheduleState> {
  const ctx = await requirePermission("device:patch");

  const rawGroup = formData.get("groupId")?.toString();
  const parsed = scheduleSchema.safeParse({
    name: formData.get("name"),
    cron: formData.get("cron"),
    scope: formData.get("scope"),
    groupId: rawGroup && rawGroup !== "__none__" ? rawGroup : null,
    deviceIds: formData.getAll("deviceIds").map(String).filter(Boolean),
    maintenanceOnly: formData.get("maintenanceOnly") === "on",
  });
  if (!parsed.success) {
    return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  }

  const { createPatchSchedule } = await import("@/server/modules/patches/patch.service");
  try {
    // With any approval policy on, the schedule waits for another member's
    // approval before it turns on (patch commands are built at run time).
    const created = await createPatchSchedule(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath("/dashboard/patches");
    revalidatePath("/dashboard/schedules");
    return { ok: true, ...(created.approval ? { approval: created.approval } : {}) };
  } catch (err) {
    return fail(err);
  }
}

export async function togglePatchScheduleAction(
  scheduleId: string,
  active: boolean,
): Promise<PatchScheduleState> {
  const ctx = await requirePermission("device:patch");
  const id = z.string().min(1).max(64).safeParse(scheduleId);
  if (!id.success) return { error: "Invalid schedule" };

  const { findPatchSchedule } = await import("@/server/modules/patches/patch.service");
  const { setScheduleStatus } = await import("@/server/modules/schedules/schedule.service");
  try {
    await findPatchSchedule(ctx.team.id, id.data);
    const { approval } = await setScheduleStatus(
      ctx.user.id,
      ctx.team.id,
      id.data,
      active ? ScheduleStatus.ACTIVE : ScheduleStatus.PAUSED,
    );
    revalidatePath("/dashboard/patches");
    return { ok: true, ...(approval ? { approval } : {}) };
  } catch (err) {
    return fail(err);
  }
}

export async function deletePatchScheduleAction(
  scheduleId: string,
): Promise<PatchScheduleState> {
  const ctx = await requirePermission("device:patch");
  const id = z.string().min(1).max(64).safeParse(scheduleId);
  if (!id.success) return { error: "Invalid schedule" };

  const { findPatchSchedule } = await import("@/server/modules/patches/patch.service");
  const { deleteSchedule } = await import("@/server/modules/schedules/schedule.service");
  try {
    await findPatchSchedule(ctx.team.id, id.data);
    await deleteSchedule(ctx.user.id, ctx.team.id, id.data);
    revalidatePath("/dashboard/patches");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

/** Live validation for the cron field. */
export async function previewPatchCronAction(cron: string): Promise<PatchScheduleState> {
  await requirePermission("device:patch");
  const parsed = z.string().trim().min(1).max(120).safeParse(cron);
  if (!parsed.success) return { error: "Cron expression is required" };

  const { nextRun } = await import("@/server/modules/schedules/schedule.service");
  try {
    const runs: string[] = [];
    let cursor = new Date();
    for (let i = 0; i < 3; i++) {
      cursor = nextRun(parsed.data, cursor);
      runs.push(cursor.toISOString().replace("T", " ").slice(0, 16));
    }
    return { ok: true, preview: runs.join(" · ") };
  } catch (err) {
    return fail(err);
  }
}
