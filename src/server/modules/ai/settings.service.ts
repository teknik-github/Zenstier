import "server-only";
import { z } from "zod";
import { AuditAction } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { AiError } from "./provider";

/**
 * Per-team AI settings: which model (on the one provider configured in env),
 * a monthly token quota, and how long conversations are kept.
 */

export interface AiSettings {
  /** Null: AI_MODEL from env. */
  model: string | null;
  monthlyTokenQuota: number | null;
  sessionRetentionDays: number | null;
  /**
   * Whether the read_logs tool may read device logs (for members who hold
   * device:read_logs). Off by default; see src/server/modules/logs.
   */
  logAccess: boolean;
}

/**
 * Model names as providers spell them: "deepseek-chat", "gpt-4o-mini",
 * "llama3.1:8b", "org/model@rev". No whitespace, quotes or control characters.
 */
const MODEL_NAME = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,99}$/;

export const aiSettingsSchema = z.object({
  model: z
    .string()
    .trim()
    .max(100)
    .nullable()
    .transform((v) => (v ? v : null))
    .refine((v) => v === null || MODEL_NAME.test(v), "Model names may only contain letters, digits and . _ : / @ + -")
    .refine(
      (v) => v === null || env.AI_ALLOWED_MODELS.length === 0 || env.AI_ALLOWED_MODELS.includes(v),
      "That model is not in AI_ALLOWED_MODELS on this server",
    ),
  monthlyTokenQuota: z.number().int().min(1000).max(1_000_000_000).nullable(),
  sessionRetentionDays: z.number().int().min(1).max(3650).nullable(),
  logAccess: z.boolean(),
});

export async function getAiSettings(teamId: string): Promise<AiSettings> {
  const team = await prisma.team.findUnique({
    where: { id: teamId },
    select: { aiModel: true, aiMonthlyTokenQuota: true, aiSessionRetentionDays: true, aiLogAccess: true },
  });
  if (!team) throw new AiError("Team not found", "not_found");
  return {
    model: team.aiModel,
    monthlyTokenQuota: team.aiMonthlyTokenQuota,
    sessionRetentionDays: team.aiSessionRetentionDays,
    logAccess: team.aiLogAccess,
  };
}

/** The model a team's requests use. */
export function effectiveModel(settings: Pick<AiSettings, "model">): string {
  // A model allowed when it was saved may since have been removed from the
  // server's list; fall back rather than sending it.
  if (settings.model && (env.AI_ALLOWED_MODELS.length === 0 || env.AI_ALLOWED_MODELS.includes(settings.model))) {
    return settings.model;
  }
  return env.AI_MODEL;
}

export async function updateAiSettings(
  actor: { userId: string; teamId: string },
  input: z.input<typeof aiSettingsSchema>,
): Promise<AiSettings> {
  const parsed = aiSettingsSchema.safeParse(input);
  if (!parsed.success) throw new AiError(parsed.error.issues[0]?.message ?? "Invalid settings", "invalid");
  const before = await getAiSettings(actor.teamId);
  const after = parsed.data;
  if (
    before.model === after.model &&
    before.monthlyTokenQuota === after.monthlyTokenQuota &&
    before.sessionRetentionDays === after.sessionRetentionDays &&
    before.logAccess === after.logAccess
  ) {
    return before;
  }
  await prisma.$transaction([
    prisma.team.update({
      where: { id: actor.teamId },
      data: {
        aiModel: after.model,
        aiMonthlyTokenQuota: after.monthlyTokenQuota,
        aiSessionRetentionDays: after.sessionRetentionDays,
        aiLogAccess: after.logAccess,
      },
    }),
    prisma.auditLog.create({
      data: {
        userId: actor.userId,
        teamId: actor.teamId,
        action: AuditAction.AI_SETTINGS_UPDATED,
        targetType: "team",
        targetId: actor.teamId,
        metadata: { before: { ...before }, after: { ...after } },
      },
    }),
  ]);
  return after;
}
