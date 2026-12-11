"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";
import { firewallOpSchema } from "@/lib/firewall";
import type { HeldForApproval } from "@/server/modules/approvals/approval.gate";

const log = logger.child({ module: "firewall-actions" });

export interface FirewallActionResult {
  ok: boolean;
  error?: string;
  description?: string;
  rollbackId?: string;
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
  approvals: HeldForApproval[];
}

const targetSchema = z
  .object({
    deviceIds: z.array(z.string().min(1).max(128)).max(500).default([]),
    groupId: z.string().min(1).max(64).nullable().optional(),
  })
  .refine((v) => v.deviceIds.length > 0 || v.groupId, {
    message: "Select at least one device or a group",
  });

const EXPECTED = new Set(["FirewallError", "CommandNotAllowedError", "ApprovalError"]);

/**
 * Applies one firewall or fail2ban change. The client sends the operation as
 * data; the script is built on the server from the validated values, never
 * from text the client wrote.
 */
export async function firewallChangeAction(
  target: { deviceIds?: string[]; groupId?: string | null },
  op: unknown,
  reason?: string,
): Promise<FirewallActionResult> {
  // Server Actions are reachable by direct POST, so authorise here.
  const ctx = await requirePermission("firewall:manage");
  const empty = { dispatched: [], skipped: [], approvals: [] };

  const t = targetSchema.safeParse(target);
  if (!t.success) return { ok: false, error: t.error.issues[0]?.message ?? "Invalid target", ...empty };
  const parsed = firewallOpSchema.safeParse(op);
  if (!parsed.success) {
    return { ok: false, error: parsed.error.issues[0]?.message ?? "Invalid change", ...empty };
  }
  const why = z.string().trim().max(500).optional().safeParse(reason);

  const { dispatchFirewallChange } = await import("@/server/modules/firewall/firewall.service");
  try {
    const result = await dispatchFirewallChange(
      ctx.user.id,
      ctx.team.id,
      parsed.data,
      { deviceIds: t.data.deviceIds, groupId: t.data.groupId ?? null },
      why.success && why.data ? { reason: why.data } : {},
    );
    for (const id of t.data.deviceIds) revalidatePath(`/dashboard/devices/${id}`);
    revalidatePath("/dashboard/firewall");
    return { ok: true, ...result };
  } catch (err) {
    log.warn("firewall change rejected", { op: parsed.data.op, error: String(err) });
    if (err instanceof Error && (EXPECTED.has(err.name) || err.message)) {
      return { ok: false, error: err.message, ...empty };
    }
    return { ok: false, error: "The change could not be sent", ...empty };
  }
}

/** Re-reads the firewall state; firewall managers may refresh without device:update. */
export async function refreshFirewallAction(deviceId: string): Promise<{ ok: boolean; error?: string }> {
  const ctx = await requirePermission("firewall:manage");
  const parsed = z.string().min(1).max(128).safeParse(deviceId);
  if (!parsed.success) return { ok: false, error: "Invalid device" };
  const { refreshFacts } = await import("@/server/modules/devices/facts.service");
  try {
    await refreshFacts(ctx.team.id, parsed.data);
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Refresh failed" };
  }
}
