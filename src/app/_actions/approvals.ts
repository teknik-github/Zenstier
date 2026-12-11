"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import {
  getTeamContext,
  requirePermission,
} from "@/server/modules/teams/context";
import {
  ApprovalError,
  approveRequest,
  cancelRequest,
  rejectRequest,
  updateApprovalPolicy,
} from "@/server/modules/approvals/approval.service";
import {
  MAX_TTL_MINUTES,
  MIN_TTL_MINUTES,
  parsePatternList,
} from "@/server/modules/approvals/policy";

export interface ApprovalActionState {
  ok?: boolean;
  error?: string;
  /** Set when an approval dispatched. */
  dispatched?: number;
}

function fail(err: unknown): ApprovalActionState {
  if (err instanceof ApprovalError) return { error: err.message };
  if (err instanceof Error && err.name === "ForbiddenError") {
    return { error: "You do not have permission to do that" };
  }
  throw err;
}

const decisionSchema = z.object({
  requestId: z.string().min(1).max(64),
  note: z.string().max(500).optional(),
});

export async function approveRequestAction(
  requestId: string,
  note?: string,
): Promise<ApprovalActionState> {
  const ctx = await requirePermission("command:approve");
  const parsed = decisionSchema.safeParse({ requestId, note });
  if (!parsed.success) return { error: "Invalid request" };
  try {
    const outcome = await approveRequest(
      ctx.user.id,
      ctx.team.id,
      parsed.data.requestId,
      parsed.data.note,
    );
    return { ok: true, dispatched: outcome.dispatched.length };
  } catch (err) {
    return fail(err);
  } finally {
    revalidatePath("/dashboard/approvals");
  }
}

export async function rejectRequestAction(
  requestId: string,
  note?: string,
): Promise<ApprovalActionState> {
  const ctx = await requirePermission("command:approve");
  const parsed = decisionSchema.safeParse({ requestId, note });
  if (!parsed.success) return { error: "Invalid request" };
  try {
    await rejectRequest(ctx.user.id, ctx.team.id, parsed.data.requestId, parsed.data.note);
    return { ok: true };
  } catch (err) {
    return fail(err);
  } finally {
    revalidatePath("/dashboard/approvals");
  }
}

/** Withdraws the caller's own request; the service checks ownership. */
export async function cancelRequestAction(
  requestId: string,
): Promise<ApprovalActionState> {
  const ctx = await getTeamContext();
  const parsed = decisionSchema.safeParse({ requestId });
  if (!parsed.success) return { error: "Invalid request" };
  try {
    await cancelRequest(ctx.user.id, ctx.team.id, parsed.data.requestId);
    return { ok: true };
  } catch (err) {
    return fail(err);
  } finally {
    revalidatePath("/dashboard/approvals");
  }
}

const policySchema = z
  .object({
    mode: z.enum(["OFF", "CONDITIONAL", "ALL"]),
    patterns: z.array(z.string()),
    deviceThreshold: z.coerce.number().int().min(1).max(100_000).nullable(),
    ttlMinutes: z.coerce.number().int().min(MIN_TTL_MINUTES).max(MAX_TTL_MINUTES),
  })
  .refine(
    (v) =>
      v.mode !== "CONDITIONAL" ||
      v.patterns.length > 0 ||
      v.deviceThreshold !== null,
    {
      message: "Add a risky pattern or a device threshold, or pick another mode",
      path: ["patterns"],
    },
  );

export async function updateApprovalPolicyAction(
  _prev: ApprovalActionState,
  formData: FormData,
): Promise<ApprovalActionState> {
  const ctx = await requirePermission("team:manage_settings");
  const threshold = formData.get("deviceThreshold")?.toString().trim();
  const parsed = policySchema.safeParse({
    mode: formData.get("mode"),
    patterns: parsePatternList(formData.get("patterns")?.toString() ?? ""),
    deviceThreshold: threshold ? threshold : null,
    ttlMinutes: formData.get("ttlMinutes") ?? 60,
  });
  if (!parsed.success) {
    return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  }
  try {
    await updateApprovalPolicy(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath("/dashboard/team/settings");
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}
