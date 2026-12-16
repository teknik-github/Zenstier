"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import {
  IntegrityError,
  acknowledgeIntegrity,
} from "@/server/modules/devices/integrity.service";

export interface IntegrityActionResult {
  ok: boolean;
  error?: string;
}

/** Accepts the device's latest agent report as its integrity baseline. */
export async function acknowledgeIntegrityAction(
  deviceId: string,
): Promise<IntegrityActionResult> {
  // Server Actions are reachable by direct POST, so authorise here.
  const ctx = await requirePermission("device:manage_integrity");
  const parsed = z.string().min(1).max(128).safeParse(deviceId);
  if (!parsed.success) return { ok: false, error: "Invalid device" };
  try {
    await acknowledgeIntegrity({ userId: ctx.user.id, teamId: ctx.team.id }, parsed.data);
  } catch (err) {
    if (err instanceof IntegrityError) return { ok: false, error: err.message };
    throw err;
  }
  revalidatePath(`/dashboard/devices/${parsed.data}`);
  return { ok: true };
}
