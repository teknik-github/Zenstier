"use server";

import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";
import type { HeldForApproval } from "@/server/modules/approvals/approval.gate";

const log = logger.child({ module: "terminal-actions" });

export async function openTerminalAction(
  deviceId: string,
  cols: number,
  rows: number,
): Promise<
  | { ok: true; sessionId: string }
  | { ok: true; approval: HeldForApproval }
  | { ok: false; error: string }
> {
  const ctx = await requirePermission("terminal:open");
  const parsed = z
    .object({
      deviceId: z.string().min(1).max(128),
      cols: z.number().int().min(10).max(1000),
      rows: z.number().int().min(5).max(1000),
    })
    .safeParse({ deviceId, cols, rows });
  if (!parsed.success) return { ok: false, error: "Invalid input" };

  const { openTerminal, TerminalError } = await import("@/server/modules/terminal/terminal.service");
  try {
    const res = await openTerminal(
      { userId: ctx.user.id, teamId: ctx.team.id },
      parsed.data.deviceId,
      parsed.data.cols,
      parsed.data.rows,
    );
    // Held by the approval policy: a second member must grant access first.
    if ("approval" in res) return { ok: true, approval: res.approval };
    return { ok: true, sessionId: res.sessionId };
  } catch (err) {
    if (err instanceof TerminalError) return { ok: false, error: err.message };
    log.error("open terminal failed", { error: String(err) });
    return { ok: false, error: "Could not open a terminal" };
  }
}

export async function closeTerminalAction(sessionId: string): Promise<{ ok: boolean }> {
  const ctx = await requirePermission("terminal:open");
  if (!z.string().uuid().safeParse(sessionId).success) return { ok: false };
  const { closeTerminal } = await import("@/server/modules/terminal/terminal.service");
  try {
    await closeTerminal({ userId: ctx.user.id, teamId: ctx.team.id }, sessionId);
    return { ok: true };
  } catch {
    return { ok: false };
  }
}
