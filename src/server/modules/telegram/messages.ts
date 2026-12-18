import "server-only";
import { ApprovalKind, ApprovalStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import type { ProposalView } from "@/server/modules/ai/proposal.service";
import { escapeHtml, chunkPlain, renderTelegramHtml } from "@/lib/telegram";
import { mintButtons } from "./callbacks";
import type { ActiveGateway, LinkedMember } from "./gateway.service";
import { TelegramApiError, callTelegram, type InlineButton } from "./telegram.api";

/**
 * Outbound messages: text in Telegram HTML (with a plain-text fallback),
 * proposal cards with Run/Dismiss, approval cards with Approve/Reject.
 *
 * Buttons are minted per recipient (callbacks.ts), so a card forwarded or
 * screenshotted is useless to anyone else.
 */

/** Proposal buttons outlive a chat session but not a working day. */
const PROPOSAL_BUTTON_TTL_MS = 12 * 60 * 60_000;
/** Commands longer than this are not shown in full, so they get no Run/Approve button. */
const MAX_SHOWN_COMMAND = 3000;

function htmlToPlain(html: string): string {
  return html
    .replace(/<[^>]+>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

/**
 * Sends one HTML message. If Telegram still cannot parse it (it should never
 * happen; renderTelegramHtml keeps entities balanced), the same text goes out
 * as plain text rather than not at all.
 */
export async function sendHtml(
  token: string,
  chatId: number,
  html: string,
  opts: { keyboard?: InlineButton[][]; replyTo?: number } = {},
): Promise<number> {
  const base: Record<string, unknown> = {
    chat_id: chatId,
    link_preview_options: { is_disabled: true },
    ...(opts.keyboard?.length ? { reply_markup: { inline_keyboard: opts.keyboard } } : {}),
    ...(opts.replyTo ? { reply_parameters: { message_id: opts.replyTo, allow_sending_without_reply: true } } : {}),
  };
  try {
    const sent = await callTelegram<{ message_id: number }>(token, "sendMessage", { ...base, text: html, parse_mode: "HTML" });
    return sent.message_id;
  } catch (err) {
    if (!(err instanceof TelegramApiError) || err.status !== 400 || !/parse entities/i.test(err.description)) throw err;
    const sent = await callTelegram<{ message_id: number }>(token, "sendMessage", { ...base, text: htmlToPlain(html).slice(0, 4096) });
    return sent.message_id;
  }
}

/** Plain text, chunked; no parse mode, so nothing can be malformed. */
export async function sendPlain(token: string, chatId: number, text: string): Promise<void> {
  for (const chunk of chunkPlain(text)) {
    await callTelegram(token, "sendMessage", { chat_id: chatId, text: chunk, link_preview_options: { is_disabled: true } });
  }
}

/** Model markdown, rendered and chunked; an optional footer goes on the last chunk. */
export async function sendMarkdown(token: string, chatId: number, markdown: string, footer?: string): Promise<number> {
  const chunks = renderTelegramHtml(markdown);
  if (footer) {
    const tail = `<i>${escapeHtml(footer)}</i>`;
    const last = chunks.at(-1);
    if (last && last.length + 2 + tail.length <= 4096) chunks[chunks.length - 1] = `${last}\n\n${tail}`;
    else chunks.push(tail);
  }
  for (const chunk of chunks) await sendHtml(token, chatId, chunk);
  return chunks.length;
}

/** Removes the buttons from a card once one was pressed. Best effort. */
export async function clearButtons(token: string, chatId: number, messageId: number): Promise<void> {
  await callTelegram(token, "editMessageReplyMarkup", {
    chat_id: chatId,
    message_id: messageId,
    reply_markup: { inline_keyboard: [] },
  }, { retries: 1 }).catch(() => undefined);
}

function nameList(names: string[], max = 15): string {
  if (!names.length) return "";
  return names.slice(0, max).join(", ") + (names.length > max ? `, +${names.length - max} more` : "");
}

// ── Proposal cards ──────────────────────────────────────────────────────────

export async function sendProposalCard(gw: ActiveGateway, link: LinkedMember, proposal: ProposalView): Promise<void> {
  const devices = proposal.deviceIds.length
    ? await prisma.device.findMany({
        where: { teamId: gw.teamId, deviceId: { in: proposal.deviceIds } },
        select: { name: true },
        orderBy: { name: "asc" },
      })
    : [];
  const shown = proposal.command.length <= MAX_SHOWN_COMMAND;
  const canExecute = link.permissions.has("command:execute");
  const lines = [
    "<b>Proposed command</b>",
    `<pre>${escapeHtml(shown ? proposal.command : proposal.command.slice(0, MAX_SHOWN_COMMAND))}</pre>`,
  ];
  if (!shown) lines.push("<i>Too long to show in full here. Review and run it from the dashboard.</i>");
  lines.push(
    devices.length
      ? `Targets: ${escapeHtml(nameList(devices.map((d) => d.name)))}`
      : "No target devices suggested. Choose targets in the dashboard.",
  );
  if (proposal.rationale) lines.push(`Assistant's reason: ${escapeHtml(proposal.rationale)}`);
  if (!canExecute) lines.push("<i>Your role cannot run commands.</i>");

  const runnable = shown && devices.length > 0 && canExecute;
  if (runnable) {
    lines.push("<i>Run sends it as you, through the team's approval policy, after you confirm with a code from your authenticator app.</i>");
  }
  const buttons = await mintButtons(
    {
      teamId: gw.teamId,
      userId: link.userId,
      telegramUserId: link.telegramUserId,
      chatId: link.chatId,
      kind: "proposal",
      targetId: proposal.id,
      actions: runnable ? ["run", "dismiss"] : ["dismiss"],
    },
    PROPOSAL_BUTTON_TTL_MS,
  );
  await sendHtml(gw.token, link.chatId, lines.join("\n"), { keyboard: [buttons] });
}

// ── Approval cards ──────────────────────────────────────────────────────────

const KIND_LABELS: Record<ApprovalKind, string> = {
  COMMAND: "Command",
  TERMINAL: "Terminal session",
  FILE_PUSH: "File push",
  FILE_PULL: "File pull",
  AGENT_UPDATE: "Agent update",
  POLICY_CHANGE: "Approval policy change",
  SCHEDULE: "Schedule",
};

/** Whether this member may decide this kind of request (the service re-checks). */
export function canDecide(link: LinkedMember, kind: ApprovalKind): boolean {
  if (!link.permissions.has("command:approve")) return false;
  return kind !== ApprovalKind.POLICY_CHANGE || link.permissions.has("team:manage_settings");
}

/**
 * Sends an approval card to an approver. Returns false (and sends nothing)
 * when the request is not pending, is theirs, or is not theirs to decide.
 */
export async function sendApprovalCard(gw: ActiveGateway, link: LinkedMember, requestId: string): Promise<boolean> {
  const request = await prisma.commandApprovalRequest.findFirst({
    where: { id: requestId, teamId: gw.teamId },
    include: { requester: { select: { name: true, email: true } } },
  });
  if (!request || request.status !== ApprovalStatus.PENDING || request.expiresAt.getTime() <= Date.now()) return false;
  if (request.requesterId === link.userId || !canDecide(link, request.kind)) return false;

  const devices = request.targetDeviceIds.length
    ? await prisma.device.findMany({
        where: { teamId: gw.teamId, deviceId: { in: request.targetDeviceIds } },
        select: { name: true },
        orderBy: { name: "asc" },
      })
    : [];
  const group = request.groupId
    ? await prisma.deviceGroup.findFirst({ where: { id: request.groupId, teamId: gw.teamId }, select: { name: true } })
    : null;
  const shown = request.command.length <= MAX_SHOWN_COMMAND;
  const minutes = Math.max(1, Math.round((request.expiresAt.getTime() - Date.now()) / 60_000));
  const lines = [
    `<b>Approval requested</b>: ${escapeHtml(KIND_LABELS[request.kind])}`,
    `From: ${escapeHtml(request.requester.name ?? request.requester.email)}`,
    `<pre>${escapeHtml(shown ? request.command : request.command.slice(0, MAX_SHOWN_COMMAND))}</pre>`,
  ];
  if (!shown) lines.push("<i>Too long to show in full here. Review it in the dashboard.</i>");
  if (group) lines.push(`Group: ${escapeHtml(group.name)}`);
  if (devices.length) lines.push(`Devices: ${escapeHtml(nameList(devices.map((d) => d.name)))}`);
  if (request.reasons.length) lines.push(`Held because: ${escapeHtml(request.reasons.join("; "))}`);
  if (request.reason) lines.push(`Requester's reason: ${escapeHtml(request.reason)}`);
  lines.push(`Expires in ${minutes} min.`);
  if (shown) lines.push("<i>Approve asks for a code from your authenticator app.</i>");

  const buttons = await mintButtons(
    {
      teamId: gw.teamId,
      userId: link.userId,
      telegramUserId: link.telegramUserId,
      chatId: link.chatId,
      kind: "approval",
      targetId: request.id,
      // Approving what you cannot read is not a review.
      actions: shown ? ["approve", "reject"] : ["reject"],
    },
    request.expiresAt.getTime() - Date.now(),
  );
  await sendHtml(gw.token, link.chatId, lines.join("\n"), { keyboard: [buttons] });
  return true;
}
