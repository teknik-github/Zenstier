"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import {
  createEnrollmentToken,
  MAX_ENROLLMENT_CIDRS,
  revokeToken,
} from "@/server/modules/tokens/token.service";
import { parseAddressRestriction } from "@/server/modules/access/ip-policy";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import type { HeldForApproval } from "@/server/modules/approvals/approval.gate";
import {
  BROKER_REVOKE_FAILED,
  deleteDevice,
  DeviceRemovalError,
} from "@/server/modules/devices/device-removal.service";

const log = logger.child({ module: "device-actions" });

const createDeviceSchema = z.object({
  name: z.string().trim().min(1, "Device name is required").max(120),
  label: z.string().trim().max(120).optional(),
  allowedCidrs: z.string().max(5_000).optional(),
});

export interface CreateDeviceState {
  ok?: boolean;
  error?: string;
  token?: string;
  deviceId?: string;
}

export async function createDeviceAction(
  _prev: CreateDeviceState,
  formData: FormData,
): Promise<CreateDeviceState> {
  // Server Actions are reachable by direct POST, so authorise here.
  const ctx = await requirePermission("device:create");

  const parsed = createDeviceSchema.safeParse({
    name: formData.get("name"),
    label: formData.get("label") || undefined,
    allowedCidrs: formData.get("allowedCidrs") || undefined,
  });
  if (!parsed.success) {
    return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  }
  // Validated here so a bad entry gets its own message rather than the
  // generic provisioning failure below.
  let allowedCidrs: string[];
  try {
    allowedCidrs = parseAddressRestriction(parsed.data.allowedCidrs, MAX_ENROLLMENT_CIDRS);
  } catch (err) {
    return { error: (err as Error).message };
  }

  try {
    const created = await createEnrollmentToken(
      ctx.user.id,
      ctx.team.id,
      parsed.data.name,
      parsed.data.label,
      null,
      { allowedCidrs },
    );
    revalidatePath("/dashboard/devices");
    return {
      ok: true,
      token: created.plaintextToken,
      deviceId: created.deviceId,
    };
  } catch (err) {
    log.error("device creation failed", { error: String(err) });
    return { error: "Could not provision the device. Is the broker reachable?" };
  }
}

export interface DeviceAccessResult {
  ok: boolean;
  error?: string;
}

export async function revokeDeviceAction(deviceId: string): Promise<DeviceAccessResult> {
  const ctx = await requirePermission("device:revoke");

  // Scoped by team, so a member cannot reach another team's device by id.
  const device = await prisma.device.findFirst({
    where: { teamId: ctx.team.id, deviceId },
    include: { tokens: true },
  });
  if (!device) return { ok: false, error: "Device not found" };

  try {
    for (const token of device.tokens) {
      await revokeToken(ctx.user.id, ctx.team.id, token.id);
    }
  } catch (err) {
    log.error("revoke failed", { deviceId, error: String(err) });
    revalidatePath("/dashboard/devices");
    return { ok: false, error: BROKER_REVOKE_FAILED };
  }
  revalidatePath("/dashboard/devices");
  return { ok: true };
}

/** Refused, with the reason, while the broker cannot revoke the credential. */
export async function deleteDeviceAction(deviceId: string): Promise<DeviceAccessResult> {
  const ctx = await requirePermission("device:delete");
  try {
    await deleteDevice(ctx.user.id, ctx.team.id, deviceId);
  } catch (err) {
    if (err instanceof DeviceRemovalError) {
      revalidatePath("/dashboard/devices");
      return { ok: false, error: err.message };
    }
    throw err;
  }
  revalidatePath("/dashboard/devices");
  return { ok: true };
}

/**
 * Asks a device for a fresh inventory. The agent's queries are read-only, but
 * they still run on the host, so this needs more than device:read.
 */
export async function refreshFactsAction(
  deviceId: string,
): Promise<{ ok: boolean; error?: string }> {
  const ctx = await requirePermission("device:update");
  const parsed = z.string().min(1).max(128).safeParse(deviceId);
  if (!parsed.success) return { ok: false, error: "Invalid device" };

  const { refreshFacts } = await import("@/server/modules/devices/facts.service");
  try {
    await refreshFacts(ctx.team.id, parsed.data);
    return { ok: true };
  } catch (err) {
    log.warn("inventory refresh rejected", { error: String(err) });
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Refresh failed",
    };
  }
}

/** Starts copying a file from a device to the dashboard. */
export async function pullFileAction(
  deviceId: string,
  remotePath: string,
): Promise<{ ok: boolean; error?: string; approval?: HeldForApproval }> {
  const ctx = await requirePermission("file:transfer");
  const parsed = z
    .object({ deviceId: z.string().min(1).max(128), remotePath: z.string().min(1).max(4096) })
    .safeParse({ deviceId, remotePath });
  if (!parsed.success) return { ok: false, error: "Invalid input" };

  const { startPull, TransferError } = await import(
    "@/server/modules/transfers/transfer.service"
  );
  try {
    const res = await startPull({ userId: ctx.user.id, teamId: ctx.team.id }, parsed.data);
    return "approval" in res ? { ok: true, approval: res.approval } : { ok: true };
  } catch (err) {
    if (err instanceof TransferError) return { ok: false, error: err.message };
    log.error("file pull failed", { error: String(err) });
    return { ok: false, error: "Could not start the transfer" };
  }
}

/** Asks a device to install the newest signed agent release. */
export async function updateAgentAction(
  deviceId: string,
): Promise<{ ok: boolean; error?: string; version?: string; approval?: HeldForApproval }> {
  const ctx = await requirePermission("device:update_agent");
  const parsed = z.string().min(1).max(128).safeParse(deviceId);
  if (!parsed.success) return { ok: false, error: "Invalid device" };

  const { requestAgentUpdate } = await import(
    "@/server/modules/devices/agent-update.service"
  );
  try {
    const res = await requestAgentUpdate({ userId: ctx.user.id, teamId: ctx.team.id }, parsed.data);
    if ("approval" in res) return { ok: true, approval: res.approval };
    return { ok: true, version: res.version };
  } catch (err) {
    log.warn("agent update rejected", { error: String(err) });
    return { ok: false, error: err instanceof Error ? err.message : "Update failed" };
  }
}
