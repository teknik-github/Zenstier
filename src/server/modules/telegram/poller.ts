import "server-only";
import { randomUUID } from "node:crypto";
import { ApprovalStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { redis } from "@/server/infrastructure/events/bus";
import { logger } from "@/server/infrastructure/logger/logger";
import { openToken, isIpRestricted, resolveLink, type ActiveGateway } from "./gateway.service";
import { handleUpdate } from "./handler";
import { canDecide, sendApprovalCard } from "./messages";
import { TelegramApiError, callTelegram, tgUpdateSchema } from "./telegram.api";

const log = logger.child({ module: "telegram" });

/**
 * The worker side of the gateway: one long-poll loop per enabled bot, plus
 * approval notifications.
 *
 * `tick()` runs on a worker timer. It starts a loop for each enabled bot,
 * stops loops whose bot was removed or whose token changed, and sends
 * approval cards for new pending requests. Each loop holds a Redis lock on
 * its bot id, so even a second worker (or a restarted one overlapping the
 * old) never runs two getUpdates on one token, which Telegram answers with
 * 409 Conflict. A rejected token disables the gateway instead of crashing
 * anything; 429 waits as long as Telegram asks; network errors back off
 * exponentially up to a minute.
 *
 * Updates are handled concurrently (an AI turn can take a minute) and at
 * most once: the offset advances as soon as they are read.
 */

const LOCK_TTL_MS = 90_000;
const MAX_BACKOFF_MS = 60_000;
/** Pending requests younger than this get a card; older ones were seen in the dashboard. */
const NOTIFY_WINDOW_MS = 15 * 60_000;

const RENEW_LOCK = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('PEXPIRE', KEYS[1], ARGV[2])
elseif redis.call('SET', KEYS[1], ARGV[1], 'NX', 'PX', ARGV[2]) then
  return 1
end
return 0
`;
const RELEASE_LOCK = `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
`;

interface Loop {
  gatewayId: string;
  sealed: string;
  abort: AbortController;
  done: Promise<void>;
}

export interface TelegramGatewayOptions {
  /** getUpdates long-poll timeout. Telegram allows up to 50. */
  pollTimeoutSec?: number;
  /** Wait while another process holds a bot's lock. */
  lockWaitMs?: number;
}

export function createTelegramGateway(options: TelegramGatewayOptions = {}) {
  const pollTimeoutSec = options.pollTimeoutSec ?? 25;
  const lockWaitMs = options.lockWaitMs ?? 10_000;
  const instance = randomUUID();
  const loops = new Map<string, Loop>();
  const inflight = new Set<Promise<void>>();
  let stopped = false;

  const track = (p: Promise<void>) => {
    inflight.add(p);
    void p.finally(() => inflight.delete(p));
  };

  const sleep = (ms: number, signal: AbortSignal) =>
    new Promise<void>((resolve) => {
      if (signal.aborted) return resolve();
      const t = setTimeout(resolve, ms);
      signal.addEventListener("abort", () => {
        clearTimeout(t);
        resolve();
      }, { once: true });
    });

  async function run(gw: ActiveGateway, startOffset: number, signal: AbortSignal): Promise<void> {
    const lockKey = `zenstier:tg:poll:${gw.botId}`;
    let offset = startOffset;
    let backoff = 1000;
    let lastBeat = 0;
    const setStatus = (data: { lastError?: string | null; enabled?: boolean; updateOffset?: bigint }) =>
      prisma.telegramGateway
        .updateMany({ where: { id: gw.id }, data: { ...data, lastPollAt: new Date() } })
        .catch((err) => log.warn("gateway status not saved", { error: String(err) }));

    while (!signal.aborted) {
      let held = false;
      try {
        held = Number(await redis().eval(RENEW_LOCK, 1, lockKey, instance, String(LOCK_TTL_MS))) === 1;
      } catch (err) {
        log.warn("telegram poll lock unavailable", { error: String(err) });
      }
      if (!held) {
        await sleep(lockWaitMs, signal);
        continue;
      }
      try {
        const updates = await callTelegram<unknown[]>(
          gw.token,
          "getUpdates",
          { offset, timeout: pollTimeoutSec, allowed_updates: ["message", "callback_query"] },
          { timeoutMs: (pollTimeoutSec + 10) * 1000, signal, retries: 0 },
        );
        backoff = 1000;
        let next = offset;
        for (const raw of Array.isArray(updates) ? updates : []) {
          const id = (raw as { update_id?: unknown })?.update_id;
          if (typeof id !== "number" || !Number.isSafeInteger(id)) continue;
          next = Math.max(next, id + 1);
          const parsed = tgUpdateSchema.safeParse(raw);
          if (parsed.success) track(handleUpdate(gw, parsed.data));
        }
        if (next !== offset) {
          offset = next;
          lastBeat = Date.now();
          await setStatus({ updateOffset: BigInt(offset), lastError: null });
        } else if (Date.now() - lastBeat > 60_000) {
          lastBeat = Date.now();
          await setStatus({ lastError: null });
        }
      } catch (err) {
        if (signal.aborted) break;
        if (err instanceof TelegramApiError && err.tokenRejected) {
          log.warn("telegram rejected the bot token; gateway disabled", { teamId: gw.teamId });
          await setStatus({ enabled: false, lastError: "Telegram rejected the bot token. Save a new token to resume." });
          break;
        }
        if (err instanceof TelegramApiError && err.status === 409) {
          await setStatus({ lastError: "Another program is reading this bot's updates (or a webhook is set)." });
          await sleep(30_000, signal);
          continue;
        }
        if (err instanceof TelegramApiError && err.status === 429) {
          await sleep(Math.min((err.retryAfterSec ?? 5) * 1000, 5 * 60_000), signal);
          continue;
        }
        const description = err instanceof TelegramApiError ? err.description : "unexpected error";
        log.warn("telegram poll failed", { teamId: gw.teamId, error: description, retryInMs: backoff });
        await setStatus({ lastError: `Cannot reach Telegram: ${description}` });
        await sleep(backoff, signal);
        backoff = Math.min(backoff * 2, MAX_BACKOFF_MS);
      }
    }
    await redis().eval(RELEASE_LOCK, 1, lockKey, instance).catch(() => undefined);
  }

  async function tick(): Promise<void> {
    if (stopped) return;
    const rows = await prisma.telegramGateway.findMany({
      where: { enabled: true },
      select: { id: true, teamId: true, botId: true, botUsername: true, tokenSealed: true, updateOffset: true },
    });
    const wanted = new Map(rows.map((r) => [r.id, r]));

    for (const [id, loop] of loops) {
      const row = wanted.get(id);
      if (!row || row.tokenSealed !== loop.sealed) {
        loop.abort.abort();
        loops.delete(id);
      }
    }

    const active: ActiveGateway[] = [];
    for (const row of rows) {
      let gw: ActiveGateway;
      try {
        gw = { id: row.id, teamId: row.teamId, botId: row.botId, botUsername: row.botUsername, token: openToken(row.tokenSealed) };
      } catch {
        // Sealed under another AUTH_SECRET: it has to be entered again.
        await prisma.telegramGateway.updateMany({
          where: { id: row.id },
          data: { enabled: false, lastError: "The stored token cannot be decrypted (was AUTH_SECRET changed?). Save it again." },
        });
        continue;
      }
      active.push(gw);
      if (!loops.has(row.id)) {
        const abort = new AbortController();
        const done = run(gw, Number(row.updateOffset), abort.signal)
          .catch((err) => log.error("telegram poll loop crashed", { teamId: gw.teamId, error: String(err) }))
          // A loop that ended on its own (crash, rejected token) is restarted
          // by the next tick if the gateway is still enabled.
          .finally(() => {
            if (loops.get(row.id)?.abort === abort) loops.delete(row.id);
          });
        loops.set(row.id, { gatewayId: row.id, sealed: row.tokenSealed, abort, done });
      }
    }

    for (const gw of active) {
      await notifyPendingApprovals(gw).catch((err) =>
        log.warn("approval notifications failed", { teamId: gw.teamId, error: String(err) }),
      );
    }
  }

  /** Stops polling and waits (briefly) for updates being handled. */
  async function stop(graceMs = 10_000): Promise<void> {
    stopped = true;
    const all = [...loops.values()];
    loops.clear();
    for (const loop of all) loop.abort.abort();
    await Promise.race([
      Promise.all([...all.map((l) => l.done), ...inflight]),
      new Promise((resolve) => setTimeout(resolve, graceMs)),
    ]);
  }

  return { tick, stop, running: () => loops.size };
}

/**
 * Sends an approval card for each new pending request in the team to every
 * linked member who opted in and may decide it, except the requester. Each
 * request is announced once (a Redis marker), across restarts and workers.
 */
export async function notifyPendingApprovals(gw: ActiveGateway): Promise<void> {
  const now = new Date();
  const pending = await prisma.commandApprovalRequest.findMany({
    where: {
      teamId: gw.teamId,
      status: ApprovalStatus.PENDING,
      createdAt: { gte: new Date(now.getTime() - NOTIFY_WINDOW_MS) },
      expiresAt: { gt: now },
    },
    select: { id: true, requesterId: true, kind: true },
    orderBy: { createdAt: "asc" },
    take: 20,
  });
  if (!pending.length) return;
  if (await isIpRestricted(gw.teamId)) return;
  const subscribers = await prisma.telegramLink.findMany({
    where: { teamId: gw.teamId, notifyApprovals: true },
    select: { userId: true },
  });
  if (!subscribers.length) return;

  for (const request of pending) {
    // Once per request, across restarts and overlapping workers.
    const first = await redis().set(`zenstier:tg:notified:${request.id}`, "1", "EX", 86_400, "NX");
    if (!first) continue;
    for (const { userId } of subscribers) {
      if (userId === request.requesterId) continue;
      const link = await resolveLink(gw.teamId, { userId });
      if (!link || !canDecide(link, request.kind)) continue;
      await sendApprovalCard(gw, link, request.id).catch((err) =>
        log.warn("approval card not sent", { requestId: request.id, error: err instanceof Error ? err.message : String(err) }),
      );
    }
  }
}
