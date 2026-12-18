"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import {
  requireTeamContext,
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
import { isStepUpRequired, requireStepUp } from "@/server/modules/auth/step-up";

export interface ApprovalActionState {
  ok?: boolean;
  error?: string;
  /** A fresh authenticator code is needed first; the browser asks and retries. */
  stepUp?: boolean;
  /** Set when an approval dispatched. */
  dispatched?: number;
  /** What an approval did, for the approver. */
  message?: string;
  /** Policy saves: the outcome, so the settings card can explain it. */
  policy?:
    | { status: "unchanged" }
    | { status: "applied"; pausedSchedules: number; unreviewed: boolean; weakenings: string[] }
    | { status: "pending"; requestId: string; expiresAt: string; weakenings: string[] };
}

function fail(err: unknown): ApprovalActionState {
  if (err instanceof ApprovalError) return { error: err.message };
  if (isStepUpRequired(err)) return { error: err.message, stepUp: true };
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
    await requireStepUp(ctx.user.id);
    const outcome = await approveRequest(
      ctx.user.id,
      ctx.team.id,
      parsed.data.requestId,
      parsed.data.note,
    );
    return { ok: true, dispatched: outcome.dispatched.length, message: outcome.message };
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
    await requireStepUp(ctx.user.id);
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
  const ctx = await requireTeamContext();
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
    requireForTerminal: z.boolean(),
    requireForFilePush: z.boolean(),
    requireForAiProposals: z.boolean(),
  })
  .refine(
    (v) =>
      v.mode !== "CONDITIONAL" ||
      v.patterns.length > 0 ||
      v.deviceThreshold !== null ||
      v.requireForTerminal ||
      v.requireForFilePush,
    {
      message: "Add a risky pattern or a device threshold, hold terminals or file pushes, or pick another mode",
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
    // Checkboxes: present when ticked, absent otherwise.
    requireForTerminal: formData.get("requireForTerminal") === "on",
    requireForFilePush: formData.get("requireForFilePush") === "on",
    requireForAiProposals: formData.get("requireForAiProposals") === "on",
  });
  if (!parsed.success) {
    return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  }
  try {
    await requireStepUp(ctx.user.id);
    const policy = await updateApprovalPolicy(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath("/dashboard/team/settings");
    revalidatePath("/dashboard/schedules");
    revalidatePath("/dashboard/approvals");
    return { ok: true, policy };
  } catch (err) {
    return fail(err);
  }
}
