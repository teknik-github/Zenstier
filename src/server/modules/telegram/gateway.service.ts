import "server-only";
import { createHash } from "node:crypto";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { redis } from "@/server/infrastructure/events/bus";
import { open, seal } from "@/server/infrastructure/crypto/secret-box";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import type { Permission } from "@/server/modules/teams/permissions";
import { formatLinkCode, generateLinkCode, normalizeLinkCode } from "@/lib/telegram";
import { BOT_TOKEN_PATTERN, TelegramApiError, callTelegram, getMe } from "./telegram.api";

/**
 * Telegram chat gateway: configuration and account links.
 *
 * Bot model: one bot per team, configured by a member with
 * `team:manage_settings`. The worker long-polls it (getUpdates), so no
 * public URL or webhook is needed. A bot serves exactly one team (unique bot
 * id), which is also what tells an inbound update which team it belongs to.
 * The token is sealed at rest (secret-box) and never leaves the server.
 *
 * Links: a member generates a one-time code in the dashboard and sends
 * `/link <code>` (or opens the t.me deep link) from a private chat with the
 * bot. The code lives 10 minutes in Redis, is single-use (GETDEL), and only
 * its hash is stored. A link binds (team, member) to one Telegram user and
 * records the member's sessionVersion, so "sign out everywhere" ends it.
 */

export class TelegramGatewayError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TelegramGatewayError";
  }
}

const TOKEN_PURPOSE = "telegram-bot-token";
export const LINK_CODE_TTL_SEC = 10 * 60;
const codeKey = (teamId: string, code: string) =>
  `zenstier:tg:link:${teamId}:${createHash("sha256").update(code).digest("hex")}`;
const userCodeKey = (teamId: string, userId: string) => `zenstier:tg:linkuser:${teamId}:${userId}`;

export interface ActiveGateway {
  id: string;
  teamId: string;
  botId: string;
  botUsername: string;
  token: string;
}

export function sealToken(token: string): string {
  return seal(token, TOKEN_PURPOSE);
}

export function openToken(sealed: string): string {
  return open(sealed, TOKEN_PURPOSE);
}

/** The team's gateway with its token opened, for server-side use only. */
export async function loadActiveGateway(teamId: string): Promise<ActiveGateway | null> {
  const row = await prisma.telegramGateway.findUnique({ where: { teamId } });
  if (!row || !row.enabled) return null;
  return { id: row.id, teamId: row.teamId, botId: row.botId, botUsername: row.botUsername, token: openToken(row.tokenSealed) };
}

// ── Gateway configuration ───────────────────────────────────────────────────

export interface GatewayView {
  botUsername: string;
  enabled: boolean;
  lastError: string | null;
  lastPollAt: string | null;
  configuredAt: string;
  linkedMembers: number;
}

/** What the settings card shows. Never includes the token. */
export async function getGatewayView(teamId: string): Promise<GatewayView | null> {
  const row = await prisma.telegramGateway.findUnique({
    where: { teamId },
    select: { botUsername: true, enabled: true, lastError: true, lastPollAt: true, updatedAt: true },
  });
  if (!row) return null;
  const linkedMembers = await prisma.telegramLink.count({ where: { teamId } });
  return {
    botUsername: row.botUsername,
    enabled: row.enabled,
    lastError: row.lastError,
    lastPollAt: row.lastPollAt?.toISOString() ?? null,
    configuredAt: row.updatedAt.toISOString(),
    linkedMembers,
  };
}

/**
 * Saves (or replaces) the team's bot. The token is checked with getMe
 * before anything is stored, and any webhook on the bot is removed because
 * Telegram refuses getUpdates while one is set.
 */
export async function configureGateway(userId: string, teamId: string, rawToken: string): Promise<GatewayView> {
  const token = rawToken.trim();
  const match = BOT_TOKEN_PATTERN.exec(token);
  if (!match) throw new TelegramGatewayError("That does not look like a Telegram bot token (expected 123456789:ABC…)");

  let bot: { id: number; username: string };
  try {
    bot = await getMe(token);
  } catch (err) {
    if (err instanceof TelegramApiError && err.tokenRejected) {
      throw new TelegramGatewayError("Telegram rejected this token. Copy it again from @BotFather.");
    }
    throw new TelegramGatewayError(
      `Could not reach Telegram to check the token${err instanceof TelegramApiError ? ` (${err.description})` : ""}`,
    );
  }
  const botId = String(bot.id);
  if (botId !== match[1]) throw new TelegramGatewayError("The token does not belong to the bot Telegram reported");

  const taken = await prisma.telegramGateway.findUnique({ where: { botId }, select: { teamId: true } });
  if (taken && taken.teamId !== teamId) {
    throw new TelegramGatewayError("This bot is already connected to another team. Create a separate bot for each team.");
  }

  try {
    await callTelegram(token, "deleteWebhook", { drop_pending_updates: false }, { retries: 1 });
  } catch (err) {
    throw new TelegramGatewayError(
      `Telegram accepted the token but the webhook could not be cleared${err instanceof TelegramApiError ? ` (${err.description})` : ""}`,
    );
  }

  const previous = await prisma.telegramGateway.findUnique({ where: { teamId }, select: { botId: true, botUsername: true } });
  const sameBot = previous?.botId === botId;
  await prisma.telegramGateway.upsert({
    where: { teamId },
    create: { teamId, botId, botUsername: bot.username, tokenSealed: sealToken(token), createdById: userId },
    update: {
      botId,
      botUsername: bot.username,
      tokenSealed: sealToken(token),
      enabled: true,
      lastError: null,
      // A different bot has its own update sequence.
      ...(sameBot ? {} : { updateOffset: BigInt(0), lastPollAt: null }),
    },
  });

  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.TELEGRAM_GATEWAY_CONFIGURED,
      targetType: "telegram_gateway",
      targetId: teamId,
      metadata: {
        botUsername: bot.username,
        ...(previous ? { replaced: previous.botUsername, sameBot } : {}),
      },
    },
  });
  return (await getGatewayView(teamId))!;
}

/** Removes the bot and every member's link to it. */
export async function removeGateway(userId: string, teamId: string): Promise<void> {
  const row = await prisma.telegramGateway.findUnique({ where: { teamId }, select: { botUsername: true } });
  if (!row) throw new TelegramGatewayError("No Telegram bot is configured");
  const [links] = await prisma.$transaction([
    prisma.telegramLink.deleteMany({ where: { teamId } }),
    prisma.telegramGateway.delete({ where: { teamId } }),
  ]);
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.TELEGRAM_GATEWAY_REMOVED,
      targetType: "telegram_gateway",
      targetId: teamId,
      metadata: { botUsername: row.botUsername, unlinked: links.count },
    },
  });
}

// ── Links ───────────────────────────────────────────────────────────────────

export interface LinkView {
  linked: boolean;
  username: string | null;
  telegramUserId: string | null;
  linkedAt: string | null;
  lastUsedAt: string | null;
  notifyApprovals: boolean;
}

export async function getLinkView(userId: string, teamId: string): Promise<LinkView> {
  let link = await prisma.telegramLink.findUnique({
    where: { teamId_userId: { teamId, userId } },
    include: { user: { select: { sessionVersion: true } } },
  });
  // Signed out everywhere since linking: the link is already dead, say so.
  if (link && link.user.sessionVersion !== link.sessionVersion) {
    await unlinkAccount(userId, teamId, "session_revoked");
    link = null;
  }
  return {
    linked: Boolean(link),
    username: link?.username ?? null,
    telegramUserId: link ? link.telegramUserId.toString() : null,
    linkedAt: link?.createdAt.toISOString() ?? null,
    lastUsedAt: link?.lastUsedAt?.toISOString() ?? null,
    notifyApprovals: link?.notifyApprovals ?? false,
  };
}

/**
 * A fresh one-time code for the member; any earlier code stops working.
 * Capped per member so the dashboard cannot be used to mint codes in bulk.
 */
export async function createLinkCode(
  userId: string,
  teamId: string,
): Promise<{ code: string; expiresAt: string; botUsername: string; deepLink: string }> {
  const gateway = await prisma.telegramGateway.findUnique({ where: { teamId }, select: { botUsername: true, enabled: true } });
  if (!gateway?.enabled) throw new TelegramGatewayError("This team has no working Telegram bot yet");
  const wait = await consumeRateLimit(`tg-linkcode:${teamId}:${userId}`, 10, 60 * 60_000);
  if (wait > 0) throw new TelegramGatewayError("Too many link codes; try again later");

  const code = generateLinkCode();
  const r = redis();
  const previous = await r.get(userCodeKey(teamId, userId));
  if (previous) await r.del(previous);
  const key = codeKey(teamId, code);
  await r.set(key, userId, "EX", LINK_CODE_TTL_SEC);
  await r.set(userCodeKey(teamId, userId), key, "EX", LINK_CODE_TTL_SEC);
  return {
    code: formatLinkCode(code),
    expiresAt: new Date(Date.now() + LINK_CODE_TTL_SEC * 1000).toISOString(),
    botUsername: gateway.botUsername,
    deepLink: `https://t.me/${gateway.botUsername}?start=${code}`,
  };
}

/** The member a code was issued to, consuming it; null if unknown or expired. */
export async function consumeLinkCode(teamId: string, input: string): Promise<string | null> {
  const code = normalizeLinkCode(input);
  if (!code) return null;
  const userId = await redis().getdel(codeKey(teamId, code));
  if (userId) await redis().del(userCodeKey(teamId, userId));
  return userId;
}

export type LinkResult =
  | { ok: true; userName: string }
  | { ok: false; reason: "taken" | "not_member" };

/** Binds the Telegram user to the member, replacing the member's old link. */
export async function linkAccount(
  teamId: string,
  userId: string,
  telegram: { userId: number; chatId: number; username: string | null },
): Promise<LinkResult> {
  const member = await prisma.teamMember.findFirst({
    where: { teamId, userId },
    select: { user: { select: { name: true, email: true, sessionVersion: true } } },
  });
  if (!member) return { ok: false, reason: "not_member" };
  const tgId = BigInt(telegram.userId);
  const other = await prisma.telegramLink.findUnique({
    where: { teamId_telegramUserId: { teamId, telegramUserId: tgId } },
    select: { userId: true },
  });
  if (other && other.userId !== userId) return { ok: false, reason: "taken" };

  await prisma.telegramLink.upsert({
    where: { teamId_userId: { teamId, userId } },
    create: {
      teamId,
      userId,
      telegramUserId: tgId,
      chatId: BigInt(telegram.chatId),
      username: telegram.username,
      sessionVersion: member.user.sessionVersion,
    },
    update: {
      telegramUserId: tgId,
      chatId: BigInt(telegram.chatId),
      username: telegram.username,
      sessionVersion: member.user.sessionVersion,
      aiSessionId: null,
    },
  });
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.TELEGRAM_LINKED,
      targetType: "telegram_link",
      targetId: userId,
      metadata: { telegramUserId: String(telegram.userId), ...(telegram.username ? { telegramUsername: telegram.username } : {}) },
    },
  });
  return { ok: true, userName: member.user.name ?? member.user.email };
}

export async function unlinkAccount(
  userId: string,
  teamId: string,
  via: "dashboard" | "telegram" | "session_revoked" | "left_team",
): Promise<boolean> {
  const link = await prisma.telegramLink.findUnique({ where: { teamId_userId: { teamId, userId } } });
  if (!link) return false;
  const { count } = await prisma.telegramLink.deleteMany({ where: { id: link.id } });
  if (count === 0) return false;
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.TELEGRAM_UNLINKED,
      targetType: "telegram_link",
      targetId: userId,
      metadata: { telegramUserId: link.telegramUserId.toString(), via },
    },
  });
  return true;
}

export async function setApprovalNotifications(userId: string, teamId: string, on: boolean): Promise<void> {
  const { count } = await prisma.telegramLink.updateMany({ where: { teamId, userId }, data: { notifyApprovals: on } });
  if (count === 0) throw new TelegramGatewayError("Link your Telegram account first");
}

export interface LinkedMember {
  linkId: string;
  userId: string;
  teamId: string;
  telegramUserId: number;
  chatId: number;
  aiSessionId: string | null;
  notifyApprovals: boolean;
  permissions: Set<Permission>;
}

/**
 * The link for a Telegram user in a team, re-validated: the member must
 * still belong to the team and must not have signed out everywhere since
 * linking. A stale link is removed and null returned.
 */
export async function resolveLink(
  teamId: string,
  where: { telegramUserId: number } | { userId: string },
): Promise<LinkedMember | null> {
  const link = await prisma.telegramLink.findUnique({
    where:
      "userId" in where
        ? { teamId_userId: { teamId, userId: where.userId } }
        : { teamId_telegramUserId: { teamId, telegramUserId: BigInt(where.telegramUserId) } },
    include: { user: { select: { sessionVersion: true } } },
  });
  if (!link) return null;
  const membership = await prisma.teamMember.findFirst({
    where: { teamId, userId: link.userId },
    select: { role: { select: { permissions: true } } },
  });
  if (!membership) {
    await unlinkAccount(link.userId, teamId, "left_team");
    return null;
  }
  if (link.user.sessionVersion !== link.sessionVersion) {
    await unlinkAccount(link.userId, teamId, "session_revoked");
    return null;
  }
  return {
    linkId: link.id,
    userId: link.userId,
    teamId,
    telegramUserId: Number(link.telegramUserId),
    chatId: Number(link.chatId),
    aiSessionId: link.aiSessionId,
    notifyApprovals: link.notifyApprovals,
    permissions: new Set(membership.role.permissions as Permission[]),
  };
}

/**
 * A team that restricts members to certain addresses gets no Telegram
 * channel: requests arrive from Telegram's servers, so the member's address
 * cannot be checked, and the gateway would be a way around the allowlist.
 */
export async function isIpRestricted(teamId: string): Promise<boolean> {
  const team = await prisma.team.findUnique({ where: { id: teamId }, select: { ipAllowlist: true } });
  return Boolean(team?.ipAllowlist.length);
}
