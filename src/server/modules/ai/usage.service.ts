import "server-only";
import { AuditAction } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import type { Usage } from "./stream";
import { billableTokens, estimateCost, monthStartUtc, quotaRemaining, type Prices } from "./pricing";

const log = logger.child({ module: "ai-usage" });

/** Insights: one row per model request, aggregated for the usage page. */

export function configuredPrices(): Prices {
  return {
    input: env.AI_PRICE_INPUT_PER_MTOK,
    cachedInput: env.AI_PRICE_CACHED_INPUT_PER_MTOK,
    output: env.AI_PRICE_OUTPUT_PER_MTOK,
  };
}

export async function recordUsage(row: {
  teamId: string;
  userId: string | null;
  sessionId: string | null;
  channel: string;
  model: string;
  usage: Usage | null;
  latencyMs: number;
  toolCalls: number;
  ok: boolean;
}): Promise<void> {
  try {
    await prisma.aiUsage.create({
      data: {
        teamId: row.teamId,
        userId: row.userId,
        sessionId: row.sessionId,
        channel: row.channel,
        model: row.model.slice(0, 100),
        promptTokens: row.usage?.promptTokens ?? 0,
        completionTokens: row.usage?.completionTokens ?? 0,
        cachedTokens: row.usage?.cachedTokens ?? 0,
        latencyMs: Math.max(0, Math.round(row.latencyMs)),
        toolCalls: row.toolCalls,
        ok: row.ok,
      },
    });
  } catch (err) {
    // Insights are bookkeeping; a failed write must not fail the answer.
    log.warn("ai usage not recorded", { error: String(err) });
  }
}

/** Prompt + completion tokens the team used this calendar month (UTC). */
export async function monthTokens(teamId: string, now = new Date()): Promise<number> {
  const agg = await prisma.aiUsage.aggregate({
    where: { teamId, createdAt: { gte: monthStartUtc(now) } },
    _sum: { promptTokens: true, completionTokens: true },
  });
  return billableTokens({
    promptTokens: agg._sum.promptTokens ?? 0,
    completionTokens: agg._sum.completionTokens ?? 0,
  });
}

/**
 * Tokens the team may still spend this month, or Infinity. Writes an audit
 * entry when the quota is already spent, so admins can see who hit it.
 */
export async function remainingQuota(
  actor: { userId: string; teamId: string },
  quota: number | null,
): Promise<number> {
  if (quota === null) return Number.POSITIVE_INFINITY;
  const used = await monthTokens(actor.teamId);
  const left = quotaRemaining(quota, used);
  if (left <= 0) {
    await prisma.auditLog.create({
      data: {
        userId: actor.userId,
        teamId: actor.teamId,
        action: AuditAction.AI_QUOTA_EXCEEDED,
        targetType: "team",
        targetId: actor.teamId,
        metadata: { quota, used },
      },
    });
  }
  return left;
}

export interface UsageTotals {
  requests: number;
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
  toolCalls: number;
  avgLatencyMs: number;
  errors: number;
  cost: number | null;
}

function totals(rows: {
  _count: { _all: number };
  _sum: { promptTokens: number | null; completionTokens: number | null; cachedTokens: number | null; toolCalls: number | null; latencyMs: number | null };
}, errors = 0): UsageTotals {
  const t = {
    promptTokens: rows._sum.promptTokens ?? 0,
    completionTokens: rows._sum.completionTokens ?? 0,
    cachedTokens: rows._sum.cachedTokens ?? 0,
  };
  const requests = rows._count._all;
  return {
    requests,
    ...t,
    toolCalls: rows._sum.toolCalls ?? 0,
    avgLatencyMs: requests ? Math.round((rows._sum.latencyMs ?? 0) / requests) : 0,
    errors,
    cost: estimateCost(t, configuredPrices()),
  };
}

const SUM = {
  _count: { _all: true },
  _sum: { promptTokens: true, completionTokens: true, cachedTokens: true, toolCalls: true, latencyMs: true },
} as const;

/**
 * Aggregates for the usage page. `userId` restricts everything to one member
 * (members without audit access only see their own usage).
 */
export async function usageInsights(teamId: string, opts: { userId?: string; days?: number } = {}) {
  const days = Math.min(Math.max(opts.days ?? 30, 1), 90);
  const since = new Date(Date.now() - days * 86_400_000);
  const where = { teamId, createdAt: { gte: since }, ...(opts.userId ? { userId: opts.userId } : {}) };
  const monthWhere = { teamId, createdAt: { gte: monthStartUtc(new Date()) }, ...(opts.userId ? { userId: opts.userId } : {}) };

  const [period, month, errors, byUser, byModel, rows, teamMonth] = await Promise.all([
    prisma.aiUsage.aggregate({ where, ...SUM }),
    prisma.aiUsage.aggregate({ where: monthWhere, ...SUM }),
    prisma.aiUsage.count({ where: { ...where, ok: false } }),
    prisma.aiUsage.groupBy({ by: ["userId"], where, ...SUM }),
    prisma.aiUsage.groupBy({ by: ["model"], where, ...SUM }),
    // Per day: aggregated in JS from a bounded read, which avoids raw SQL.
    prisma.aiUsage.findMany({
      where,
      select: { createdAt: true, promptTokens: true, completionTokens: true, cachedTokens: true, toolCalls: true },
      orderBy: { createdAt: "asc" },
      take: 50_000,
    }),
    monthTokens(teamId),
  ]);

  const users = await prisma.user.findMany({
    where: { id: { in: byUser.map((u) => u.userId).filter((v): v is string => Boolean(v)) } },
    select: { id: true, email: true, name: true },
  });
  const userName = new Map(users.map((u) => [u.id, u.name ? `${u.name} (${u.email})` : u.email]));

  const perDay = new Map<string, { promptTokens: number; completionTokens: number; cachedTokens: number; requests: number; toolCalls: number }>();
  for (const r of rows) {
    const day = r.createdAt.toISOString().slice(0, 10);
    const d = perDay.get(day) ?? { promptTokens: 0, completionTokens: 0, cachedTokens: 0, requests: 0, toolCalls: 0 };
    d.promptTokens += r.promptTokens;
    d.completionTokens += r.completionTokens;
    d.cachedTokens += r.cachedTokens;
    d.toolCalls += r.toolCalls;
    d.requests += 1;
    perDay.set(day, d);
  }
  const prices = configuredPrices();

  return {
    days,
    period: totals(period, errors),
    month: totals(month),
    teamMonthTokens: teamMonth,
    byUser: byUser
      .map((u) => ({ userId: u.userId, name: u.userId ? (userName.get(u.userId) ?? "unknown") : "former member", ...totals(u) }))
      .sort((a, b) => b.promptTokens + b.completionTokens - (a.promptTokens + a.completionTokens)),
    byModel: byModel
      .map((m) => ({ model: m.model, ...totals(m) }))
      .sort((a, b) => b.requests - a.requests),
    perDay: [...perDay.entries()].map(([day, d]) => ({ day, ...d, cost: estimateCost(d, prices) })),
    pricesConfigured: estimateCost({ promptTokens: 1, completionTokens: 1, cachedTokens: 0 }, prices) !== null,
  };
}
