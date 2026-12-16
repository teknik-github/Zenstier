import "server-only";
import { z } from "zod";
import { env } from "@/server/config/env";

/**
 * Minimal Telegram Bot API client.
 *
 * Plain fetch to TELEGRAM_API_BASE rather than safe-fetch: the host is the
 * operator's configuration (api.telegram.org, or a mirror where it is
 * blocked), never a user-supplied URL, and the only user-supplied part, the
 * bot token, must match BOT_TOKEN_PATTERN, so it cannot change the path.
 * safe-fetch would also refuse a mirror or egress proxy on the LAN.
 *
 * The token sits in the URL path, as the Bot API requires, so URLs are never
 * logged and errors carry the method and Telegram's description only.
 */

export const BOT_TOKEN_PATTERN = /^(\d{5,15}):[A-Za-z0-9_-]{30,64}$/;

export class TelegramApiError extends Error {
  constructor(
    readonly method: string,
    /** HTTP status; 0 for a network failure or timeout. */
    readonly status: number,
    readonly description: string,
    readonly retryAfterSec?: number,
  ) {
    super(`Telegram ${method}: ${description}`);
    this.name = "TelegramApiError";
  }

  /** The token is wrong or revoked; retrying will not help. */
  get tokenRejected(): boolean {
    return this.status === 401 || this.status === 404;
  }
}

interface CallOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
  /** Retries after a 429 or a network error. getUpdates handles its own. */
  retries?: number;
}

const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((resolve) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => {
      clearTimeout(t);
      resolve();
    }, { once: true });
  });

export async function callTelegram<T>(
  token: string,
  method: string,
  params: Record<string, unknown> = {},
  opts: CallOptions = {},
): Promise<T> {
  if (!BOT_TOKEN_PATTERN.test(token)) throw new TelegramApiError(method, 401, "invalid token format");
  const retries = opts.retries ?? 2;
  for (let attempt = 0; ; attempt++) {
    try {
      return await callOnce<T>(token, method, params, opts);
    } catch (err) {
      if (!(err instanceof TelegramApiError) || attempt >= retries || opts.signal?.aborted) throw err;
      if (err.status === 429) {
        // Telegram says how long; a very long wait is better reported than slept through.
        const wait = err.retryAfterSec ?? 1;
        if (wait > 30) throw err;
        await sleep(wait * 1000, opts.signal);
      } else if (err.status === 0 || err.status >= 500) {
        await sleep(1000 * (attempt + 1), opts.signal);
      } else {
        throw err;
      }
    }
  }
}

async function callOnce<T>(
  token: string,
  method: string,
  params: Record<string, unknown>,
  opts: CallOptions,
): Promise<T> {
  const timeout = AbortSignal.timeout(opts.timeoutMs ?? 10_000);
  const signal = opts.signal ? AbortSignal.any([opts.signal, timeout]) : timeout;
  let response: Response;
  try {
    response = await fetch(`${env.TELEGRAM_API_BASE.replace(/\/$/, "")}/bot${token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params),
      signal,
      redirect: "error",
    });
  } catch (err) {
    // undici's errors can embed the URL in their cause; keep only the kind.
    const e = err as { name?: string; cause?: { code?: string } };
    const kind = e.name === "TimeoutError" ? "timed out" : e.name === "AbortError" ? "aborted" : (e.cause?.code ?? "network error");
    throw new TelegramApiError(method, 0, kind);
  }
  const body = (await response.json().catch(() => null)) as {
    ok?: boolean;
    result?: T;
    description?: string;
    error_code?: number;
    parameters?: { retry_after?: number };
  } | null;
  if (response.ok && body?.ok) return body.result as T;
  const description = String(body?.description ?? `HTTP ${response.status}`)
    .split(token).join("[redacted]")
    .slice(0, 300);
  const retryAfter = Number(body?.parameters?.retry_after);
  throw new TelegramApiError(
    method,
    body?.error_code ?? response.status,
    description,
    Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : undefined,
  );
}

// ── Untrusted inbound shapes ────────────────────────────────────────────────
// Everything from Telegram is parsed, never trusted: unknown fields are
// dropped and anything malformed is ignored.

const tgId = z.number().int().safe();

export const tgUserSchema = z.object({
  id: tgId,
  is_bot: z.boolean().optional(),
  username: z.string().max(64).optional(),
  first_name: z.string().max(256).optional(),
});

const tgChatSchema = z.object({
  id: tgId,
  type: z.string().max(32),
});

export const tgMessageSchema = z.object({
  message_id: tgId,
  from: tgUserSchema.optional(),
  chat: tgChatSchema,
  date: z.number().optional(),
  text: z.string().max(10_000).optional(),
});

export const tgCallbackSchema = z.object({
  id: z.string().min(1).max(128),
  from: tgUserSchema,
  message: z.object({ message_id: tgId, chat: tgChatSchema }).optional(),
  data: z.string().max(256).optional(),
});

export const tgUpdateSchema = z.object({
  update_id: tgId,
  message: tgMessageSchema.optional(),
  callback_query: tgCallbackSchema.optional(),
});

export type TgUpdate = z.infer<typeof tgUpdateSchema>;
export type TgMessage = z.infer<typeof tgMessageSchema>;
export type TgCallback = z.infer<typeof tgCallbackSchema>;

export interface InlineButton {
  text: string;
  callback_data: string;
}

export interface BotIdentity {
  id: number;
  username: string;
}

export async function getMe(token: string): Promise<BotIdentity> {
  const me = await callTelegram<{ id: number; is_bot: boolean; username?: string }>(token, "getMe", {}, { retries: 1 });
  if (!me?.is_bot || !me.username) throw new TelegramApiError("getMe", 400, "not a bot account");
  return { id: me.id, username: me.username };
}
