"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import type { ComplianceSeverity } from "@/generated/prisma/enums";
import { requirePermission } from "@/server/modules/teams/context";
import { COMPLIANCE_SEVERITIES, ruleConfigSchema } from "@/lib/compliance";
import {
  ComplianceError,
  createRule,
  deleteRule,
  setRuleEnabled,
  updateRule,
} from "@/server/modules/compliance/compliance.service";

export interface ComplianceActionState {
  ok?: boolean;
  error?: string;
}

function fail(err: unknown): ComplianceActionState {
  if (err instanceof ComplianceError) return { error: err.message };
  if (err instanceof Error && err.name === "ForbiddenError") {
    return { error: "You do not have permission to do that" };
  }
  throw err;
}

const ruleInputSchema = z.object({
  name: z.string().trim().min(1, "Name is required").max(80),
  severity: z.enum(COMPLIANCE_SEVERITIES),
  groupId: z.string().min(1).max(64).nullable(),
  config: ruleConfigSchema,
});

const idSchema = z.string().min(1).max(64);

function revalidate() {
  revalidatePath("/dashboard/compliance");
  revalidatePath("/dashboard/devices/[deviceId]", "page");
}

/**
 * Creates a rule, or updates one when `ruleId` is given. Either way every
 * device in scope is re-evaluated before this returns, so the page that
 * reloads shows results rather than a blank column.
 */
export async function saveComplianceRuleAction(
  ruleId: string | null,
  input: unknown,
): Promise<ComplianceActionState> {
  const ctx = await requirePermission("compliance:manage");
  const parsed = ruleInputSchema.safeParse(input);
  if (!parsed.success) {
    return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  }
  const data = {
    ...parsed.data,
    severity: parsed.data.severity as ComplianceSeverity,
  };

  try {
    if (ruleId) {
      await updateRule(ctx.user.id, ctx.team.id, idSchema.parse(ruleId), data);
    } else {
      await createRule(ctx.user.id, ctx.team.id, data);
    }
    revalidate();
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function toggleComplianceRuleAction(
  ruleId: string,
  enabled: boolean,
): Promise<ComplianceActionState> {
  const ctx = await requirePermission("compliance:manage");
  const id = idSchema.safeParse(ruleId);
  if (!id.success || typeof enabled !== "boolean") return { error: "Invalid input" };
  try {
    await setRuleEnabled(ctx.user.id, ctx.team.id, id.data, enabled);
    revalidate();
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function deleteComplianceRuleAction(
  ruleId: string,
): Promise<ComplianceActionState> {
  const ctx = await requirePermission("compliance:manage");
  const id = idSchema.safeParse(ruleId);
  if (!id.success) return { error: "Invalid input" };
  try {
    await deleteRule(ctx.user.id, ctx.team.id, id.data);
    revalidate();
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}
