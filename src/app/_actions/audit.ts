"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import {
  AuditSinkError,
  createSink,
  deleteSink,
  rotateSinkSecret,
  sendTestEvent,
  setSinkEnabled,
} from "@/server/modules/audit/audit-sink.service";

export interface AuditSinkActionState {
  ok?: boolean;
  error?: string;
  /** Shown once, after creation or rotation. */
  secret?: string;
  report?: string;
}

const PATH = "/dashboard/team/settings";

function fail(err: unknown): AuditSinkActionState {
  if (err instanceof AuditSinkError) return { error: err.message };
  if (err instanceof Error && err.name === "ForbiddenError") {
    return { error: "You do not have permission to do that" };
  }
  throw err;
}

const sinkId = z.string().min(1).max(64);

const createSchema = z.object({
  name: z.string().trim().min(1, "Name is required").max(80),
  url: z.string().trim().min(1, "Endpoint URL is required").max(500),
  includeHistory: z.boolean(),
});

// Streaming the audit trail off-site is a team-wide setting, and the secret it
// mints can forge deliveries, so it sits with the other settings rather than
// with audit:read.
export async function createAuditSinkAction(
  _prev: AuditSinkActionState,
  formData: FormData,
): Promise<AuditSinkActionState> {
  const ctx = await requirePermission("team:manage_settings");
  const parsed = createSchema.safeParse({
    name: formData.get("name"),
    url: formData.get("url"),
    includeHistory: formData.get("includeHistory") === "on",
  });
  if (!parsed.success) {
    return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  }
  try {
    const { secret } = await createSink(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath(PATH);
    return { ok: true, secret };
  } catch (err) {
    return fail(err);
  }
}

export async function setAuditSinkEnabledAction(
  id: string,
  enabled: boolean,
): Promise<AuditSinkActionState> {
  const ctx = await requirePermission("team:manage_settings");
  const parsed = z.object({ id: sinkId, enabled: z.boolean() }).safeParse({ id, enabled });
  if (!parsed.success) return { error: "Invalid input" };
  try {
    await setSinkEnabled(ctx.user.id, ctx.team.id, parsed.data.id, parsed.data.enabled);
    revalidatePath(PATH);
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function rotateAuditSinkSecretAction(id: string): Promise<AuditSinkActionState> {
  const ctx = await requirePermission("team:manage_settings");
  const parsed = sinkId.safeParse(id);
  if (!parsed.success) return { error: "Invalid input" };
  try {
    const secret = await rotateSinkSecret(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath(PATH);
    return { ok: true, secret };
  } catch (err) {
    return fail(err);
  }
}

export async function deleteAuditSinkAction(id: string): Promise<AuditSinkActionState> {
  const ctx = await requirePermission("team:manage_settings");
  const parsed = sinkId.safeParse(id);
  if (!parsed.success) return { error: "Invalid input" };
  try {
    await deleteSink(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath(PATH);
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function testAuditSinkAction(id: string): Promise<AuditSinkActionState> {
  const ctx = await requirePermission("team:manage_settings");
  const parsed = sinkId.safeParse(id);
  if (!parsed.success) return { error: "Invalid input" };
  try {
    const report = await sendTestEvent(ctx.user, ctx.team.id, parsed.data);
    revalidatePath(PATH);
    return { ok: true, report };
  } catch (err) {
    return fail(err);
  }
}
