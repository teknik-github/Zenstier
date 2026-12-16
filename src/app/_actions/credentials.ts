"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import {
  MAX_ROTATION_DAYS,
  MIN_ROTATION_DAYS,
  requestCredentialRotation,
  setCredentialRotationDays,
} from "@/server/modules/devices/credential-rotation";

export interface RotationActionResult {
  ok: boolean;
  requested?: number;
  error?: string;
}

/** Rotates one device's broker password. */
export async function rotateDeviceCredentialAction(
  deviceId: string,
): Promise<RotationActionResult> {
  // Server Actions are reachable by direct POST, so authorise here.
  const ctx = await requirePermission("device:rotate_credential");
  const parsed = z.string().min(1).max(128).safeParse(deviceId);
  if (!parsed.success) return { ok: false, error: "Invalid device" };

  const { requested } = await requestCredentialRotation(
    { userId: ctx.user.id, teamId: ctx.team.id },
    { deviceId: parsed.data },
  );
  revalidatePath(`/dashboard/devices/${parsed.data}`);
  if (requested === 0) {
    return {
      ok: false,
      error: "This device cannot be rotated now: it is already rotating, or it is not enrolled.",
    };
  }
  return { ok: true, requested };
}

/** Rotates every enrolled device in the team that is not already rotating. */
export async function rotateAllCredentialsAction(): Promise<RotationActionResult> {
  const ctx = await requirePermission("device:rotate_credential");
  const { requested } = await requestCredentialRotation(
    { userId: ctx.user.id, teamId: ctx.team.id },
    { all: true },
  );
  revalidatePath("/dashboard/team/settings");
  return { ok: true, requested };
}

export interface RotationIntervalState {
  ok?: boolean;
  error?: string;
}

const intervalSchema = z.object({
  enabled: z.boolean(),
  days: z.coerce.number().int().min(MIN_ROTATION_DAYS).max(MAX_ROTATION_DAYS).optional(),
});

/** Sets or clears the team's automatic rotation interval. */
export async function updateCredentialRotationIntervalAction(
  _prev: RotationIntervalState,
  formData: FormData,
): Promise<RotationIntervalState> {
  const ctx = await requirePermission("team:manage_settings");
  const enabled = formData.get("enabled") === "on";
  const parsed = intervalSchema.safeParse({
    enabled,
    days: enabled ? formData.get("days") : undefined,
  });
  if (!parsed.success || (parsed.data.enabled && parsed.data.days === undefined)) {
    return { error: `Choose between ${MIN_ROTATION_DAYS} and ${MAX_ROTATION_DAYS} days` };
  }
  await setCredentialRotationDays(
    { userId: ctx.user.id, teamId: ctx.team.id },
    parsed.data.enabled ? parsed.data.days! : null,
  );
  revalidatePath("/dashboard/team/settings");
  return { ok: true };
}
