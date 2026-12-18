"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";

const log = logger.child({ module: "vuln-actions" });

export interface VulnActionState {
  ok?: boolean;
  error?: string;
}

function fail(err: unknown): VulnActionState {
  if (err instanceof Error && (err.name === "VulnError" || err.name === "PatchError" || err.name === "ApprovalError")) {
    return { error: err.message };
  }
  if (err instanceof Error && err.name === "ForbiddenError") {
    return { error: "You do not have permission to do that" };
  }
  throw err;
}

function revalidate(deviceId?: string | null) {
  revalidatePath("/dashboard/vulnerabilities");
  if (deviceId) revalidatePath(`/dashboard/devices/${deviceId}`);
}

const advisoryId = z.string().trim().min(1).max(200);
const publicDeviceId = z.string().trim().min(1).max(128);

const ignoreSchema = z.object({
  advisoryId,
  deviceId: publicDeviceId.nullable().optional(),
  reason: z.string().trim().min(3, "Give a reason for accepting the risk").max(500),
  // yyyy-mm-dd from a date input; the ignore lapses at the end of that day (UTC).
  expiresOn: z
    .string()
    .trim()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "Pick a valid date")
    .optional()
    .or(z.literal("")),
});

/** Accept the risk of an advisory on one device, or team-wide without one. */
export async function ignoreAdvisoryAction(input: {
  advisoryId: string;
  deviceId?: string | null;
  reason: string;
  expiresOn?: string;
}): Promise<VulnActionState> {
  const ctx = await requirePermission("vuln:manage");
  const parsed = ignoreSchema.safeParse(input);
  if (!parsed.success) return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  const { expiresOn } = parsed.data;
  const expiresAt = expiresOn ? new Date(`${expiresOn}T23:59:59.999Z`) : null;
  if (expiresAt && Number.isNaN(expiresAt.getTime())) return { error: "Pick a valid date" };
  const { ignoreAdvisory } = await import("@/server/modules/vulnerabilities/vuln.service");
  try {
    await ignoreAdvisory(ctx.user.id, ctx.team.id, {
      advisoryId: parsed.data.advisoryId,
      deviceId: parsed.data.deviceId ?? null,
      reason: parsed.data.reason,
      expiresAt,
    });
  } catch (err) {
    return fail(err);
  }
  revalidate(parsed.data.deviceId);
  return { ok: true };
}

export async function removeIgnoreAction(ignoreId: string): Promise<VulnActionState> {
  const ctx = await requirePermission("vuln:manage");
  const id = z.string().min(1).max(64).safeParse(ignoreId);
  if (!id.success) return { error: "Invalid input" };
  const { removeIgnore } = await import("@/server/modules/vulnerabilities/vuln.service");
  try {
    await removeIgnore(ctx.user.id, ctx.team.id, id.data);
  } catch (err) {
    return fail(err);
  }
  revalidate();
  return { ok: true };
}

export async function rescanDeviceAction(deviceId: string): Promise<VulnActionState> {
  const ctx = await requirePermission("vuln:manage");
  const id = publicDeviceId.safeParse(deviceId);
  if (!id.success) return { error: "Invalid input" };
  const { requestRescan } = await import("@/server/modules/vulnerabilities/vuln.service");
  try {
    await requestRescan(ctx.user.id, ctx.team.id, id.data);
  } catch (err) {
    return fail(err);
  }
  revalidate(id.data);
  return { ok: true };
}

export interface UpgradeResult extends VulnActionState {
  dispatched?: number;
  held?: number;
  skipped?: { deviceId: string; reason: string }[];
  /** One command per device that went out, followed live in the browser. */
  runs?: { deviceId: string; commandId: string }[];
  /** Batches waiting for a second member, followed live until decided. */
  heldRequests?: { requestId: string; expiresAt: string; reasons: string[]; deviceIds: string[] }[];
  /** Display names for every device id above. */
  names?: Record<string, string>;
}

const upgradeSchema = z.object({
  deviceIds: z.array(publicDeviceId).max(500).default([]),
  advisoryId: advisoryId.nullable().optional(),
});

/**
 * Upgrades the installed packages behind open findings that have a fix. The
 * script is built on the server by the patches module and dispatched through
 * dispatchCommand, so role allowlists and the approval policy apply.
 */
export async function upgradeVulnerablePackagesAction(input: {
  deviceIds?: string[];
  advisoryId?: string | null;
}): Promise<UpgradeResult> {
  const ctx = await requirePermission("device:patch");
  const parsed = upgradeSchema.safeParse(input);
  if (!parsed.success) return { error: parsed.error.issues[0]?.message ?? "Invalid input" };
  const { upgradeVulnerablePackages } = await import("@/server/modules/vulnerabilities/vuln.service");
  try {
    const r = await upgradeVulnerablePackages(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath("/dashboard/patches");
    const ids = [
      ...new Set([...r.dispatched.map((d) => d.deviceId), ...r.held.flatMap((h) => h.deviceIds), ...r.skipped.map((s) => s.deviceId)]),
    ];
    const { prisma } = await import("@/server/infrastructure/db/prisma");
    const devices = await prisma.device.findMany({
      where: { teamId: ctx.team.id, deviceId: { in: ids } },
      select: { deviceId: true, name: true },
    });
    return {
      ok: true,
      dispatched: r.dispatched.length,
      held: r.held.reduce((n, h) => n + h.devices, 0),
      skipped: r.skipped,
      runs: r.dispatched,
      heldRequests: r.held.map(({ requestId, expiresAt, reasons, deviceIds }) => ({ requestId, expiresAt, reasons, deviceIds })),
      names: Object.fromEntries(devices.map((d) => [d.deviceId, d.name])),
    };
  } catch (err) {
    log.warn("package upgrade rejected", { error: String(err) });
    if (err instanceof Error && !["VulnError", "PatchError", "ApprovalError", "ForbiddenError"].includes(err.name)) {
      return { error: err.message };
    }
    return fail(err);
  }
}
