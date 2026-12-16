import "server-only";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { toProposalView } from "@/server/modules/ai/proposal.service";
import { isIpRestricted, loadActiveGateway, resolveLink } from "./gateway.service";
import { sendApprovalCard, sendMarkdown, sendPlain, sendProposalCard } from "./messages";

const log = logger.child({ module: "telegram" });

export type DeliveryResult =
  | { ok: true; messages: number }
  | { ok: false; reason: "no_gateway" | "not_linked" | "ip_restricted" | "send_failed" };

export interface DeliveryOptions {
  /** "markdown" (default) renders model output; "plain" sends it verbatim. */
  format?: "markdown" | "plain";
  /** Proposals to attach as Run/Dismiss cards. Must be the member's own. */
  proposalIds?: string[];
  /** Pending approval requests to attach as Approve/Reject cards. */
  approvalRequestIds?: string[];
}

/**
 * Sends a message to a member's linked Telegram chat, for modules that run
 * without a chat of their own (alert investigations, scheduled AI tasks).
 *
 *   await deliverToTelegram(userId, teamId, report, { proposalIds: [p.id] });
 *
 * Buttons are minted for this member only and act as this member through the
 * same services as the dashboard: a proposal card runs via runProposal (role
 * allowlist and approval policy apply), an approval card via the approval
 * service (no self-approval, role checks, expiry). Proposals that are not the
 * member's own, and requests the member may not decide, are skipped. Never
 * throws for delivery problems; the result says what happened.
 */
export async function deliverToTelegram(
  userId: string,
  teamId: string,
  text: string,
  opts: DeliveryOptions = {},
): Promise<DeliveryResult> {
  const gw = await loadActiveGateway(teamId).catch(() => null);
  if (!gw) return { ok: false, reason: "no_gateway" };
  const link = await resolveLink(teamId, { userId });
  if (!link) return { ok: false, reason: "not_linked" };
  if (await isIpRestricted(teamId)) return { ok: false, reason: "ip_restricted" };

  let messages = 0;
  try {
    if (text.trim()) {
      if (opts.format === "plain") {
        await sendPlain(gw.token, link.chatId, text);
        messages += 1;
      } else {
        messages += await sendMarkdown(gw.token, link.chatId, text);
      }
    }
    if (opts.proposalIds?.length) {
      const proposals = await prisma.aiProposal.findMany({
        where: { id: { in: opts.proposalIds.slice(0, 10) }, teamId, userId },
        orderBy: { createdAt: "asc" },
      });
      for (const p of proposals) {
        await sendProposalCard(gw, link, toProposalView(p));
        messages += 1;
      }
    }
    for (const requestId of opts.approvalRequestIds?.slice(0, 10) ?? []) {
      if (await sendApprovalCard(gw, link, requestId)) messages += 1;
    }
  } catch (err) {
    log.warn("telegram delivery failed", { teamId, error: err instanceof Error ? err.message : String(err) });
    return { ok: false, reason: "send_failed" };
  }
  return { ok: true, messages };
}
