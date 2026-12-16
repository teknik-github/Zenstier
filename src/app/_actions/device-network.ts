"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { requestClientAddress } from "@/server/infrastructure/net/client-ip";
import {
  DeviceIpPolicyError,
  updateDeviceIpPolicy,
  updateTeamDeviceIpPolicy,
} from "@/server/modules/devices/ip-policy";

export interface DeviceIpPolicyState {
  ok?: boolean;
  error?: string;
  /** The refusal can be overridden by ticking the confirmation. */
  needsConfirmation?: boolean;
  /** Saved, but the broker did not take it yet (the worker retries). */
  brokerWarning?: string;
  /** Live sessions the broker dropped because of the change. */
  kicked?: number;
}

const deviceSchema = z.object({
  deviceId: z.string().min(1).max(128),
  mode: z.enum(["inherit", "custom"]),
  allowlist: z.string().max(20_000),
  confirmLockout: z.boolean(),
});

/** Sets one device's source-address list, or makes it follow the team default. */
export async function updateDeviceIpPolicyAction(
  _prev: DeviceIpPolicyState,
  formData: FormData,
): Promise<DeviceIpPolicyState> {
  // Server Actions are reachable by direct POST, so authorise here.
  const ctx = await requirePermission("device:manage_network");
  const parsed = deviceSchema.safeParse({
    deviceId: formData.get("deviceId"),
    mode: formData.get("mode"),
    allowlist: formData.get("allowlist") ?? "",
    confirmLockout: formData.get("confirmLockout") === "on",
  });
  if (!parsed.success) return { error: "Invalid input" };

  try {
    const result = await updateDeviceIpPolicy(
      { userId: ctx.user.id, teamId: ctx.team.id },
      {
        deviceId: parsed.data.deviceId,
        inherit: parsed.data.mode === "inherit",
        allowlist: parsed.data.allowlist,
        confirmLockout: parsed.data.confirmLockout,
      },
      await requestClientAddress(),
    );
    revalidatePath(`/dashboard/devices/${parsed.data.deviceId}`);
    return {
      ok: true,
      kicked: result.broker.kicked,
      ...(result.broker.applied ? {} : { brokerWarning: result.broker.error }),
    };
  } catch (err) {
    if (err instanceof DeviceIpPolicyError) {
      return { error: err.message, needsConfirmation: err.needsConfirmation };
    }
    throw err;
  }
}

const teamSchema = z.object({
  allowlist: z.string().max(20_000),
  confirmLockout: z.boolean(),
});

/** Sets the list every device without its own list follows. */
export async function updateTeamDeviceIpPolicyAction(
  _prev: DeviceIpPolicyState,
  formData: FormData,
): Promise<DeviceIpPolicyState> {
  const ctx = await requirePermission("device:manage_network");
  const parsed = teamSchema.safeParse({
    allowlist: formData.get("allowlist") ?? "",
    confirmLockout: formData.get("confirmLockout") === "on",
  });
  if (!parsed.success) return { error: "Invalid input" };

  try {
    const result = await updateTeamDeviceIpPolicy(
      { userId: ctx.user.id, teamId: ctx.team.id },
      parsed.data,
      await requestClientAddress(),
    );
    revalidatePath("/dashboard/team/settings");
    return {
      ok: true,
      kicked: result.broker.kicked,
      ...(result.broker.applied ? {} : { brokerWarning: result.broker.error }),
    };
  } catch (err) {
    if (err instanceof DeviceIpPolicyError) {
      return { error: err.message, needsConfirmation: err.needsConfirmation };
    }
    throw err;
  }
}
