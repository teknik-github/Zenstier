"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import {
  createApiToken,
  revokeApiToken,
} from "@/server/modules/api/api-token.service";
import { logger } from "@/server/infrastructure/logger/logger";
import { isStepUpRequired, requireStepUp } from "@/server/modules/auth/step-up";

const log = logger.child({ module: "api-token-actions" });

const createSchema = z.object({
  name: z.string().trim().min(1, "Name is required").max(80),
  permissions: z.array(z.string()).min(1, "Choose at least one permission"),
  expiresInDays: z.enum(["30", "90", "365", "never"]),
  allowedCidrs: z.string().max(5_000),
});

export interface CreateApiTokenState {
  ok?: boolean;
  error?: string;
  /** Shown once. */
  token?: string;
  /** A fresh authenticator code is needed first. */
  stepUp?: boolean;
}

export async function createApiTokenAction(
  _prev: CreateApiTokenState,
  formData: FormData,
): Promise<CreateApiTokenState> {
  const ctx = await requirePermission("api_token:manage");

  const parsed = createSchema.safeParse({
    name: formData.get("name"),
    permissions: formData.getAll("permissions").map(String),
    expiresInDays: formData.get("expiresInDays"),
    allowedCidrs: formData.get("allowedCidrs") ?? "",
  });
  if (!parsed.success) {
    return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  }

  try {
    await requireStepUp(ctx.user.id);
    const created = await createApiToken(ctx, {
      name: parsed.data.name,
      permissions: parsed.data.permissions,
      expiresInDays:
        parsed.data.expiresInDays === "never" ? null : Number(parsed.data.expiresInDays),
      allowedCidrs: parsed.data.allowedCidrs,
    });
    revalidatePath("/dashboard/team/api-tokens");
    return { ok: true, token: created.plaintext };
  } catch (err) {
    if (isStepUpRequired(err)) return { error: err.message, stepUp: true };
    log.warn("api token creation rejected", { error: String(err) });
    return { error: err instanceof Error ? err.message : "Could not create token" };
  }
}

export async function revokeApiTokenAction(
  tokenId: string,
): Promise<{ ok: boolean; error?: string }> {
  const ctx = await requirePermission("api_token:manage");
  const parsed = z.string().min(1).max(64).safeParse(tokenId);
  if (!parsed.success) return { ok: false, error: "Invalid token" };
  try {
    await revokeApiToken(ctx, parsed.data);
    revalidatePath("/dashboard/team/api-tokens");
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Could not revoke" };
  }
}
