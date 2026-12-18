"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";
import { ROLLOUT_LIMITS as L } from "@/lib/rollout-plan";

const log = logger.child({ module: "rollout-actions" });

export interface RolloutActionState {
  ok?: boolean;
  error?: string;
}

const PATH = "/dashboard/updates";

function fail(err: unknown): RolloutActionState {
  if (err instanceof Error && (err.name === "RolloutError" || err.name === "ApprovalError")) {
    return { error: err.message };
  }
  if (err instanceof Error && err.name === "ForbiddenError") {
    return { error: "You do not have permission to do that" };
  }
  log.error("rollout action failed", { error: String(err) });
  return { error: "Something went wrong" };
}

/**
 * Rollouts send updates without the per-command approval gate, as schedules
 * do, so the gate applies when one is created or resumed: while the team's
 * approval policy is on, only a member who can approve commands may start or
 * resume a rollout. (Schedules went further: activating one the policy would
 * hold is an approval request; rollouts only ever install signed releases.)
 */
async function assertRolloutAllowed(teamId: string, canApprove: boolean) {
  if (canApprove) return;
  const { ApprovalError, getApprovalPolicy } = await import(
    "@/server/modules/approvals/approval.service"
  );
  const policy = await getApprovalPolicy(teamId);
  if (policy.mode !== "OFF") {
    throw new ApprovalError(
      "The team's approval policy is on, so only a member who can approve commands may start or resume a rollout",
    );
  }
}

const int = (r: { min: number; max: number }, label: string) =>
  z.coerce
    .number({ message: `${label} must be a number` })
    .int(`${label} must be a whole number`)
    .min(r.min, `${label} must be at least ${r.min}`)
    .max(r.max, `${label} must be at most ${r.max}`);

const createSchema = z
  .object({
    groupId: z.string().min(1).max(64).nullable(),
    canaryMode: z.enum(["count", "percent"]),
    canarySize: z.coerce.number().int(),
    waveSize: int(L.waveSize, "Wave size"),
    waveIntervalMinutes: int(L.waveIntervalMinutes, "Wave interval"),
    failureThresholdPercent: int(L.failureThresholdPercent, "Failure threshold"),
    updateTimeoutMinutes: int(L.updateTimeoutMinutes, "Update timeout"),
    soakMinutes: int(L.soakMinutes, "Soak period"),
    maintenanceOnly: z.boolean().default(false),
  })
  .superRefine((v, ctx) => {
    const r = v.canaryMode === "percent" ? L.canaryPercent : L.canaryCount;
    if (!Number.isInteger(v.canarySize) || v.canarySize < r.min || v.canarySize > r.max) {
      ctx.addIssue({
        code: "custom",
        path: ["canarySize"],
        message: `Canary must be ${r.min} to ${r.max}${v.canaryMode === "percent" ? "%" : " devices"}`,
      });
    }
  });

export async function createRolloutAction(
  _prev: RolloutActionState,
  formData: FormData,
): Promise<RolloutActionState> {
  const ctx = await requirePermission("device:update_agent");

  const rawGroup = formData.get("groupId")?.toString();
  const parsed = createSchema.safeParse({
    groupId: rawGroup && rawGroup !== "__all__" ? rawGroup : null,
    canaryMode: formData.get("canaryMode"),
    canarySize: formData.get("canarySize"),
    waveSize: formData.get("waveSize"),
    waveIntervalMinutes: formData.get("waveIntervalMinutes"),
    failureThresholdPercent: formData.get("failureThresholdPercent"),
    updateTimeoutMinutes: formData.get("updateTimeoutMinutes"),
    soakMinutes: formData.get("soakMinutes"),
    maintenanceOnly: formData.get("maintenanceOnly") === "on",
  });
  if (!parsed.success) {
    return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  }
  const v = parsed.data;

  const { createRollout } = await import("@/server/modules/rollouts/rollout.service");
  try {
    await assertRolloutAllowed(ctx.team.id, ctx.can("command:approve"));
    await createRollout(
      { userId: ctx.user.id, teamId: ctx.team.id },
      {
        groupId: v.groupId,
        canary: v.canaryMode === "percent" ? { percent: v.canarySize } : { count: v.canarySize },
        waveSize: v.waveSize,
        waveIntervalMinutes: v.waveIntervalMinutes,
        failureThresholdPercent: v.failureThresholdPercent,
        updateTimeoutMinutes: v.updateTimeoutMinutes,
        soakMinutes: v.soakMinutes,
        maintenanceOnly: v.maintenanceOnly,
      },
    );
    revalidatePath(PATH);
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

const idSchema = z.string().min(1).max(64);

export async function setRolloutStateAction(
  rolloutId: string,
  to: "pause" | "resume" | "cancel",
): Promise<RolloutActionState> {
  const ctx = await requirePermission("device:update_agent");
  const id = idSchema.safeParse(rolloutId);
  const op = z.enum(["pause", "resume", "cancel"]).safeParse(to);
  if (!id.success || !op.success) return { error: "Invalid request" };

  const service = await import("@/server/modules/rollouts/rollout.service");
  const actor = { userId: ctx.user.id, teamId: ctx.team.id };
  try {
    if (op.data === "pause") await service.pauseRollout(actor, id.data);
    else if (op.data === "cancel") await service.cancelRollout(actor, id.data);
    else {
      await assertRolloutAllowed(ctx.team.id, ctx.can("command:approve"));
      await service.resumeRollout(actor, id.data);
    }
    revalidatePath(PATH);
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}
