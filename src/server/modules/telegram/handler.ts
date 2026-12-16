import "server-only";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { redis } from "@/server/infrastructure/events/bus";
import { logger } from "@/server/infrastructure/logger/logger";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { AiError, loadAgentActor, runAgentTurn, type AgentEvent } from "@/server/modules/ai/agent.service";
import { dismissProposal, runProposal, type ProposalView } from "@/server/modules/ai/proposal.service";
import { approveRequest, rejectRequest } from "@/server/modules/approvals/approval.service";
import { parseCommand, toolSummary } from "@/lib/telegram";
import { consumeCallback, type CallbackRecord } from "./callbacks";
import {
  consumeLinkCode,
  isIpRestricted,
  linkAccount,
  resolveLink,
  unlinkAccount,
  type ActiveGateway,
  type LinkedMember,
} from "./gateway.service";
import { clearButtons, sendHtml, sendMarkdown, sendPlain, sendProposalCard } from "./messages";
import { callTelegram, type TgCallback, type TgMessage, type TgUpdate } from "./telegram.api";

const log = logger.child({ module: "telegram" });

/**
 * Inbound updates for one team's bot.
 *
 * Everything in an update is untrusted. The only identity that counts is the
 * Telegram user id of a link made with a one-time code; text is handed to the
 * assistant as the member's message, exactly like the web console, and
 * buttons act only after consumeCallback has matched the press to the member
 * it was minted for. The model never presses anything: a button press is an
 * update from the linked human.
 */

const UNLINKED_REPLY =
  "This is a private Zenstier bot. To use it, link your account from the Zenstier dashboard (Security, Telegram).";
const HELP = [
  "Ask anything about your fleet in plain words; the assistant reads devices, metrics and history as you.",
  "",
  "Commands it proposes come with Run and Dismiss buttons. Run sends the command as you, through your role's allowlist and the team's approval policy.",
  "",
  "/new  start a fresh conversation",
  "/unlink  disconnect this Telegram account",
  "/help  this message",
].join("\n");

export async function handleUpdate(gw: ActiveGateway, update: TgUpdate): Promise<void> {
  // At most once per update, even if two pollers briefly overlap.
  const fresh = await redis().set(`zenstier:tg:upd:${gw.botId}:${update.update_id}`, "1", "EX", 86_400, "NX");
  if (!fresh) return;
  try {
    if (update.callback_query) await handleCallback(gw, update.callback_query);
    else if (update.message) await handleMessage(gw, update.message);
  } catch (err) {
    log.error("telegram update failed", { teamId: gw.teamId, error: err instanceof Error ? err.message : String(err) });
  }
}

// ── Messages ────────────────────────────────────────────────────────────────

async function handleMessage(gw: ActiveGateway, msg: TgMessage): Promise<void> {
  const from = msg.from;
  if (!from || from.is_bot) return;
  if (msg.chat.type !== "private" || msg.chat.id !== from.id) {
    // Groups would let everyone in them read replies meant for one member.
    if (msg.chat.type === "group" || msg.chat.type === "supergroup") {
      await callTelegram(gw.token, "leaveChat", { chat_id: msg.chat.id }, { retries: 0 }).catch(() => undefined);
    }
    return;
  }
  const chatId = msg.chat.id;
  const text = (msg.text ?? "").trim();
  const command = text ? parseCommand(text, gw.botUsername) : null;

  if (command && (command.name === "link" || command.name === "start") && command.args) {
    await handleLink(gw, from, chatId, command.args);
    return;
  }

  const link = await resolveLink(gw.teamId, { telegramUserId: from.id });
  if (!link) {
    await replyUnlinked(gw, chatId, from.id);
    return;
  }
  if (await isIpRestricted(gw.teamId)) {
    await sendPlain(gw.token, chatId, "This team restricts access by IP address, so the Telegram gateway is turned off.");
    return;
  }
  await prisma.telegramLink.update({ where: { id: link.linkId }, data: { lastUsedAt: new Date() } }).catch(() => undefined);

  if (command) {
    switch (command.name) {
      case "new":
        await prisma.telegramLink.update({ where: { id: link.linkId }, data: { aiSessionId: null } });
        await sendPlain(gw.token, chatId, "Started a new conversation.");
        return;
      case "unlink":
        await unlinkAccount(link.userId, gw.teamId, "telegram");
        await sendPlain(gw.token, chatId, "This Telegram account is no longer linked. Link it again from the dashboard at any time.");
        return;
      case "link":
        await sendPlain(gw.token, chatId, "Already linked. Send /unlink first to link a different account.");
        return;
      default:
        await sendPlain(gw.token, chatId, HELP);
        return;
    }
  }
  if (!text) {
    await sendPlain(gw.token, chatId, "Only text messages are supported.");
    return;
  }
  await chat(gw, link, text);
}

/** One generic reply per Telegram user per hour; nothing else. */
async function replyUnlinked(gw: ActiveGateway, chatId: number, telegramUserId: number): Promise<void> {
  const first = await redis().set(`zenstier:tg:unlinked:${gw.teamId}:${telegramUserId}`, "1", "EX", 3600, "NX");
  if (first) await sendPlain(gw.token, chatId, UNLINKED_REPLY);
}

async function handleLink(
  gw: ActiveGateway,
  from: { id: number; username?: string },
  chatId: number,
  code: string,
): Promise<void> {
  // Guessing is capped per Telegram user and per bot; the limiter fails closed.
  const perUser = await consumeRateLimit(`tg-link:${gw.teamId}:${from.id}`, 5, 15 * 60_000);
  const perBot = perUser > 0 ? 1 : await consumeRateLimit(`tg-link:${gw.teamId}`, 60, 60 * 60_000);
  if (perUser > 0 || perBot > 0) {
    await sendPlain(gw.token, chatId, "Too many attempts. Try again later.");
    return;
  }
  if (await isIpRestricted(gw.teamId)) {
    await sendPlain(gw.token, chatId, "This team restricts access by IP address, so the Telegram gateway is turned off.");
    return;
  }
  const userId = await consumeLinkCode(gw.teamId, code);
  if (!userId) {
    await sendPlain(gw.token, chatId, "That code is not valid or has expired. Generate a new one in the dashboard.");
    return;
  }
  const result = await linkAccount(gw.teamId, userId, { userId: from.id, chatId, username: from.username ?? null });
  if (!result.ok) {
    await sendPlain(
      gw.token,
      chatId,
      result.reason === "taken"
        ? "This Telegram account is already linked to another member of the team."
        : "That code is not valid or has expired. Generate a new one in the dashboard.",
    );
    return;
  }
  await sendPlain(gw.token, chatId, `Linked to ${result.userName}. Ask me anything about your fleet.\n\n${HELP}`);
}

// ── Chat ────────────────────────────────────────────────────────────────────

const AI_ERROR_REPLIES: Partial<Record<AiError["code"], string>> = {
  forbidden: "Your role does not allow using the assistant.",
  not_configured: "No AI provider is configured on this Zenstier server.",
};

async function chat(gw: ActiveGateway, link: LinkedMember, text: string): Promise<void> {
  const busyKey = `zenstier:tg:busy:${gw.teamId}:${link.userId}`;
  const locked = await redis().set(busyKey, "1", "EX", env.AI_TURN_TIMEOUT_SEC + 60, "NX");
  if (!locked) {
    await sendPlain(gw.token, link.chatId, "Still working on your last message.");
    return;
  }
  const typing = () =>
    void callTelegram(gw.token, "sendChatAction", { chat_id: link.chatId, action: "typing" }, { retries: 0 }).catch(() => undefined);
  typing();
  const typingTimer = setInterval(typing, 4500);
  try {
    // Read fresh on every message: a role change applies at once.
    const actor = await loadAgentActor(link.userId, gw.teamId);
    let events: AgentEvent[];
    try {
      events = await collect(actor, link.aiSessionId, text);
    } catch (err) {
      // The conversation was deleted or pruned in the dashboard: start over.
      if (!(err instanceof AiError && err.code === "not_found" && link.aiSessionId)) throw err;
      events = await collect(actor, null, text);
    }

    const session = events.find((e): e is Extract<AgentEvent, { type: "session" }> => e.type === "session");
    if (session && session.sessionId !== link.aiSessionId) {
      await prisma.telegramLink.update({ where: { id: link.linkId }, data: { aiSessionId: session.sessionId } });
    }
    const tools = events.flatMap((e) => (e.type === "tool_end" ? [e.name] : []));
    const notices = events.flatMap((e) => (e.type === "notice" ? [e.message] : []));
    const error = events.find((e): e is Extract<AgentEvent, { type: "error" }> => e.type === "error");
    const done = events.find((e): e is Extract<AgentEvent, { type: "done" }> => e.type === "done");
    const proposals = events.flatMap((e): ProposalView[] => (e.type === "proposal" ? [e.proposal] : []));

    const answer = [done?.text.trim() || (error ? "" : "(no answer)"), ...notices]
      .filter(Boolean)
      .join("\n\n");
    if (answer) await sendMarkdown(gw.token, link.chatId, answer, toolSummary(tools) || undefined);
    if (error) await sendPlain(gw.token, link.chatId, error.message);
    for (const p of proposals) await sendProposalCard(gw, link, p);
  } catch (err) {
    if (err instanceof AiError) {
      await sendPlain(gw.token, link.chatId, AI_ERROR_REPLIES[err.code] ?? err.message);
      return;
    }
    throw err;
  } finally {
    clearInterval(typingTimer);
    await redis().del(busyKey).catch(() => undefined);
  }
}

async function collect(actor: Awaited<ReturnType<typeof loadAgentActor>>, sessionId: string | null, message: string) {
  const events: AgentEvent[] = [];
  for await (const e of runAgentTurn({ actor, sessionId, message, channel: "telegram" })) events.push(e);
  return events;
}

// ── Buttons ─────────────────────────────────────────────────────────────────

async function handleCallback(gw: ActiveGateway, cb: TgCallback): Promise<void> {
  const answer = (text: string) =>
    callTelegram(gw.token, "answerCallbackQuery", { callback_query_id: cb.id, text: text.slice(0, 190) }, { retries: 1 }).catch(
      () => undefined,
    );
  const message = cb.message;
  if (!cb.data || !message || message.chat.type !== "private" || cb.from.is_bot) {
    await answer("This button does not work here.");
    return;
  }
  const spent = await consumeCallback(cb.data, { teamId: gw.teamId, telegramUserId: cb.from.id, chatId: message.chat.id });
  if (!spent.ok) {
    if (spent.reason === "used") await clearButtons(gw.token, message.chat.id, message.message_id);
    await answer(spent.reason === "used" || spent.reason === "expired" ? "This button has already been used or has expired." : "This button is not yours.");
    return;
  }
  // The press is spent: whatever happens next, the buttons are done.
  await clearButtons(gw.token, message.chat.id, message.message_id);

  const link = await resolveLink(gw.teamId, { telegramUserId: cb.from.id });
  if (!link || link.userId !== spent.record.userId) {
    await answer("This button is not yours.");
    return;
  }
  if (await isIpRestricted(gw.teamId)) {
    await answer("This team restricts access by IP address.");
    return;
  }

  const outcome = await act(link, spent.record, spent.action);
  await answer(outcome.short);
  await sendHtml(gw.token, link.chatId, outcome.html, { replyTo: message.message_id }).catch((err) =>
    log.warn("telegram outcome not sent", { error: err instanceof Error ? err.message : String(err) }),
  );
}

interface ActOutcome {
  short: string;
  html: string;
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const said = (short: string, detail?: string): ActOutcome => ({ short, html: esc(detail ?? short) });

/** Carries out a press as the linked member, through the dashboard's services. */
async function act(link: LinkedMember, record: CallbackRecord, action: CallbackRecord["actions"][number]): Promise<ActOutcome> {
  const actor = { userId: link.userId, teamId: link.teamId };
  try {
    switch (action) {
      case "run": {
        // runAiProposalAction's gate; dispatchCommand checks the rest.
        if (!link.permissions.has("command:execute")) return said("Your role cannot run commands.");
        const proposal = await prisma.aiProposal.findFirst({
          where: { id: record.targetId, teamId: link.teamId, userId: link.userId },
          select: { deviceIds: true },
        });
        if (!proposal) return said("That proposal no longer exists.");
        const { outcome } = await runProposal(actor, record.targetId, { deviceIds: proposal.deviceIds }, { channel: "telegram" });
        if (outcome.approval) {
          const at = new Date(outcome.approval.expiresAt).toISOString().slice(11, 16);
          return said(
            "Held for approval.",
            `Held for approval by another member (expires ${at} UTC). ${outcome.approval.reasons.join("; ")}`.trim(),
          );
        }
        const skipped = outcome.skipped.length ? ` ${outcome.skipped.length} skipped: ${outcome.skipped.map((s) => s.reason).join("; ")}` : "";
        return said(`Sent to ${outcome.dispatched.length} device(s).`, `Sent to ${outcome.dispatched.length} device(s).${skipped} Results are in the dashboard.`);
      }
      case "dismiss": {
        if (!link.permissions.has("ai:use")) return said("Your role does not allow using the assistant.");
        await dismissProposal(actor, record.targetId);
        return said("Dismissed.");
      }
      case "approve": {
        // approveRequestAction's gate; the service re-checks it, refuses
        // self-approval, checks the kind and expiry, and claims it once.
        if (!link.permissions.has("command:approve")) return said("Your role cannot decide approval requests.");
        const result = await approveRequest(link.userId, link.teamId, record.targetId, undefined, { channel: "telegram" });
        return said("Approved.", `Approved. ${result.message}`);
      }
      case "reject": {
        if (!link.permissions.has("command:approve")) return said("Your role cannot decide approval requests.");
        await rejectRequest(link.userId, link.teamId, record.targetId, undefined, { channel: "telegram" });
        return said("Rejected.");
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : "That did not work.";
    return said("Refused.", `Refused: ${message}`);
  }
}
