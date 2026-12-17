"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";
import { FINGERPRINT, keyOptionsSchema, usernameSchema } from "@/lib/host-access";
import type { HeldForApproval } from "@/server/modules/approvals/approval.gate";

const log = logger.child({ module: "host-access-actions" });

export interface HostAccessActionResult {
  ok: boolean;
  error?: string;
  /** Set when the change needs an explicit confirmation; nothing was sent. */
  confirm?: { root: string[]; lastKey: string[] };
  description?: string;
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
  approvals: HeldForApproval[];
}

const EMPTY = { dispatched: [], skipped: [], approvals: [] };
const EXPECTED = new Set(["HostAccessError", "CommandNotAllowedError", "ApprovalError"]);

const deviceIds = z.array(z.string().min(1).max(128)).min(1, "Select at least one device").max(500);
const confirm = z
  .object({ root: z.boolean().optional(), lastKey: z.boolean().optional() })
  .default({});
const reason = z.string().trim().max(500).optional();

const revokeSchema = z.object({
  fingerprint: z.string().regex(FINGERPRINT, "Not a key fingerprint"),
  /** Omitted or null: every device in the team that carries the key. */
  deviceIds: deviceIds.nullable().optional(),
  users: z.array(usernameSchema).max(50).default([]),
  confirm,
  reason,
});

const addSchema = z.object({
  deviceIds,
  user: usernameSchema,
  publicKey: z.string().max(4000),
  options: keyOptionsSchema.default({
    from: [],
    restrict: false,
    noPortForwarding: false,
    noAgentForwarding: false,
    noX11Forwarding: false,
    noPty: false,
  }),
  confirm,
  reason,
});

const lockSchema = z.object({ deviceIds, user: usernameSchema, lock: z.boolean(), reason });

async function run(
  input: unknown,
  schema: z.ZodType,
  what: string,
  go: (ctx: Awaited<ReturnType<typeof requirePermission>>, data: never) => Promise<Omit<HostAccessActionResult, "ok">>,
): Promise<HostAccessActionResult> {
  // Server Actions are reachable by direct POST, so authorise here.
  const ctx = await requirePermission("host_access:manage");
  const parsed = schema.safeParse(input);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return { ok: false, error: issue?.message ?? "Invalid request", ...EMPTY };
  }
  const { HostAccessConfirmError } = await import("@/server/modules/host-access/host-access.service");
  try {
    const result = await go(ctx, parsed.data as never);
    for (const d of result.dispatched) revalidatePath(`/dashboard/devices/${d.deviceId}`);
    revalidatePath("/dashboard/ssh-keys");
    return { ok: true, ...result };
  } catch (err) {
    if (err instanceof HostAccessConfirmError) {
      return { ok: false, error: err.message, confirm: { root: err.root, lastKey: err.lastKey }, ...EMPTY };
    }
    log.warn(`${what} rejected`, { error: String(err) });
    if (err instanceof Error && (EXPECTED.has(err.name) || err.message)) {
      return { ok: false, error: err.message, ...EMPTY };
    }
    return { ok: false, error: "The change could not be sent", ...EMPTY };
  }
}

/**
 * Revokes a key by fingerprint: from the given devices (and accounts), or
 * from every device and account in the team that carries it. The key text
 * the device matches comes from its inventory, never from the client.
 */
export async function revokeKeyAction(input: unknown): Promise<HostAccessActionResult> {
  return run(input, revokeSchema, "key revoke", async (ctx, data: z.infer<typeof revokeSchema>) => {
    const { revokeKey } = await import("@/server/modules/host-access/host-access.service");
    return revokeKey(
      ctx.user.id,
      ctx.team.id,
      { fingerprint: data.fingerprint, deviceIds: data.deviceIds ?? null, users: data.users, confirm: data.confirm },
      data.reason ? { reason: data.reason } : {},
    );
  });
}

/** Adds a pasted public key to an account on the selected devices. */
export async function addKeyAction(input: unknown): Promise<HostAccessActionResult> {
  return run(input, addSchema, "key add", async (ctx, data: z.infer<typeof addSchema>) => {
    const { addKey } = await import("@/server/modules/host-access/host-access.service");
    return addKey(
      ctx.user.id,
      ctx.team.id,
      { deviceIds: data.deviceIds, user: data.user, publicKey: data.publicKey, options: data.options, confirm: data.confirm },
      data.reason ? { reason: data.reason } : {},
    );
  });
}

/** Locks or unlocks a local account (never uid 0) on the selected devices. */
export async function setAccountLockAction(input: unknown): Promise<HostAccessActionResult> {
  return run(input, lockSchema, "account lock", async (ctx, data: z.infer<typeof lockSchema>) => {
    const { setAccountLock } = await import("@/server/modules/host-access/host-access.service");
    return setAccountLock(
      ctx.user.id,
      ctx.team.id,
      { deviceIds: data.deviceIds, user: data.user, lock: data.lock },
      data.reason ? { reason: data.reason } : {},
    );
  });
}

/** Re-reads accounts and keys; managers may refresh without device:update. */
export async function refreshHostAccessAction(deviceId: string): Promise<{ ok: boolean; error?: string }> {
  const ctx = await requirePermission("host_access:manage");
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
