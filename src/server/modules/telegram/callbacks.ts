import "server-only";
import { z } from "zod";
import { redis } from "@/server/infrastructure/events/bus";
import { deriveKey } from "@/server/infrastructure/crypto/secret-box";
import { newCallbackNonce, signCallback, verifyCallback, type CallbackAction } from "@/lib/telegram";
import type { InlineButton } from "./telegram.api";

/**
 * Inline-button callbacks.
 *
 * Each message with buttons gets one random nonce naming a server-side
 * record in Redis: the team, the member, the Telegram user and chat it was
 * sent to, what it acts on, and which actions it offers. The callback data
 * is that nonce plus the action, an expiry and an HMAC over all of it, the
 * team and the recipient's Telegram user id (src/lib/telegram.ts).
 *
 * A press is honoured only if the MAC verifies for the presser, the record
 * still exists (it is taken with GETDEL, so every button on the message is
 * single-use together), and the record's team, Telegram user and chat match
 * the update. Database ids never appear in callback data.
 */

const recordSchema = z.object({
  teamId: z.string(),
  userId: z.string(),
  telegramUserId: z.number(),
  chatId: z.number(),
  kind: z.enum(["proposal", "approval"]),
  targetId: z.string(),
  actions: z.array(z.enum(["run", "dismiss", "approve", "reject"])),
});
export type CallbackRecord = z.infer<typeof recordSchema>;

const key = (nonce: string) => `zenstier:tg:cb:${nonce}`;
/** What the MAC binds besides the button itself: this team's bot, this Telegram user. */
const subject = (teamId: string, telegramUserId: number) => `${teamId}:${telegramUserId}`;
let macKey: Buffer | null = null;
const callbackKey = () => (macKey ??= deriveKey("telegram-callback"));

const LABELS: Record<CallbackAction, string> = { run: "Run", dismiss: "Dismiss", approve: "Approve", reject: "Reject" };

/** Stores the record and returns one row of buttons for it. */
export async function mintButtons(record: CallbackRecord, ttlMs: number): Promise<InlineButton[]> {
  const nonce = newCallbackNonce();
  const ttl = Math.max(1000, Math.floor(ttlMs));
  await redis().set(key(nonce), JSON.stringify(record), "PX", ttl);
  const expiresAtSec = Math.floor((Date.now() + ttl) / 1000);
  return record.actions.map((action) => ({
    text: LABELS[action],
    callback_data: signCallback({ nonce, action, expiresAtSec, subject: subject(record.teamId, record.telegramUserId) }, callbackKey()),
  }));
}

export type ConsumeResult =
  | { ok: true; record: CallbackRecord; action: CallbackAction }
  | { ok: false; reason: "malformed" | "bad_signature" | "expired" | "used" | "mismatch" };

/**
 * Verifies and spends a press. Signature and expiry are checked before the
 * record is touched, so another user pressing (or forging) a button cannot
 * burn the real recipient's.
 */
export async function consumeCallback(
  data: string,
  press: { teamId: string; telegramUserId: number; chatId: number },
): Promise<ConsumeResult> {
  const verdict = verifyCallback(data, subject(press.teamId, press.telegramUserId), callbackKey());
  if (!verdict.ok) return verdict;
  const raw = await redis().getdel(key(verdict.nonce));
  if (!raw) return { ok: false, reason: "used" };
  let record: CallbackRecord;
  try {
    record = recordSchema.parse(JSON.parse(raw));
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (
    record.teamId !== press.teamId ||
    record.telegramUserId !== press.telegramUserId ||
    record.chatId !== press.chatId ||
    !record.actions.includes(verdict.action)
  ) {
    return { ok: false, reason: "mismatch" };
  }
  return { ok: true, record, action: verdict.action };
}
