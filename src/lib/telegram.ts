/**
 * Pure helpers for the Telegram chat gateway: rendering model output as
 * Telegram HTML in chunks that fit one message, parsing bot commands and
 * link codes, and signing inline-button callback data.
 *
 * Dependency-free (node:crypto only) so the unit tests (telegram.test.mjs)
 * run with `node --experimental-strip-types` and share this implementation
 * with the worker.
 */
import { createHmac, randomBytes, randomInt, timingSafeEqual } from "node:crypto";

/** Telegram's limit for one message's text. */
export const TELEGRAM_TEXT_LIMIT = 4096;
/** Telegram's limit for inline button callback data, in bytes. */
export const CALLBACK_DATA_LIMIT = 64;

// ── Rendering ───────────────────────────────────────────────────────────────

/**
 * HTML parse mode needs only these three escaped, and anything else Telegram
 * accepts verbatim. Markdown modes need a dozen characters escaped by context
 * and reject the whole message on one mistake, which model output (and
 * hostnames with underscores) would hit constantly.
 */
export function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/**
 * One line of model markdown: `code`, **bold** and "# heading" become tags,
 * everything else is escaped text. Links stay as their literal text: an
 * href built from model output is not something to hand a reader.
 */
export function renderInline(line: string): string {
  const heading = /^\s{0,3}#{1,6}\s+(.*)$/.exec(line);
  if (heading) return `<b>${renderSpans(heading[1]!)}</b>`;
  return renderSpans(line);
}

function renderSpans(line: string): string {
  const span = /`([^`\n]+)`|\*\*([^*\n]+?)\*\*/g;
  let out = "";
  let last = 0;
  let match: RegExpExecArray | null;
  while ((match = span.exec(line)) !== null) {
    out += escapeHtml(line.slice(last, match.index));
    out += match[1] !== undefined ? `<code>${escapeHtml(match[1])}</code>` : `<b>${escapeHtml(match[2]!)}</b>`;
    last = match.index + match[0].length;
  }
  return out + escapeHtml(line.slice(last));
}

type Block = { code: boolean; lines: string[] };

/** Splits on ``` fences; an unclosed fence runs to the end. */
function splitBlocks(markdown: string): Block[] {
  const blocks: Block[] = [];
  let current: Block = { code: false, lines: [] };
  for (const line of markdown.replace(/\r\n?/g, "\n").split("\n")) {
    if (/^\s*```/.test(line)) {
      if (current.lines.length || current.code) blocks.push(current);
      current = { code: !current.code, lines: [] };
      continue;
    }
    current.lines.push(line);
  }
  if (current.lines.length) blocks.push(current);
  return blocks;
}

/** Cuts a raw string so each piece renders within `limit`. */
function splitRaw(raw: string, render: (s: string) => string, limit: number): string[] {
  if (render(raw).length <= limit) return [raw];
  if (raw.length <= 1) return [raw];
  // Prefer a space near the middle, so words survive.
  const mid = Math.floor(raw.length / 2);
  const space = raw.lastIndexOf(" ", mid);
  const at = space > mid / 2 ? space + 1 : mid;
  return [...splitRaw(raw.slice(0, at), render, limit), ...splitRaw(raw.slice(at), render, limit)];
}

/**
 * Renders model markdown as Telegram HTML messages, each within `limit`.
 *
 * Every piece is self-contained (tags open and close inside one line or one
 * <pre>), so a message boundary can never split an entity: Telegram rejects
 * the whole message on an unbalanced tag. A code block longer than a message
 * continues in a fresh <pre> in the next one.
 */
export function renderTelegramHtml(markdown: string, limit = TELEGRAM_TEXT_LIMIT): string[] {
  const pieces: string[] = [];
  for (const block of splitBlocks(markdown)) {
    if (block.code) {
      if (block.lines.every((l) => !l.trim())) continue;
      const room = limit - "<pre></pre>".length;
      let buf: string[] = [];
      let size = 0;
      const flush = () => {
        if (buf.length) pieces.push(`<pre>${buf.join("\n")}</pre>`);
        buf = [];
        size = 0;
      };
      for (const raw of block.lines) {
        for (const part of splitRaw(raw, escapeHtml, room)) {
          const line = escapeHtml(part);
          if (buf.length && size + 1 + line.length > room) flush();
          buf.push(line);
          size += (buf.length > 1 ? 1 : 0) + line.length;
        }
      }
      flush();
    } else {
      for (const raw of block.lines) {
        for (const part of splitRaw(raw, renderInline, limit)) pieces.push(renderInline(part));
      }
    }
  }
  return pack(pieces, limit);
}

/** Joins pieces with newlines into as few messages as fit. */
function pack(pieces: string[], limit: number): string[] {
  const messages: string[] = [];
  let current: string | null = null;
  for (const piece of pieces) {
    if (current === null) current = piece;
    else if (current.length + 1 + piece.length <= limit) current += `\n${piece}`;
    else {
      messages.push(current);
      current = piece;
    }
  }
  if (current !== null) messages.push(current);
  // Telegram refuses empty or whitespace-only text.
  return messages.map((m) => m.replace(/^\n+|\n+$/g, "")).filter((m) => m.trim().length > 0);
}

/** Plain-text chunks within `limit`, cut at line breaks where possible. */
export function chunkPlain(text: string, limit = TELEGRAM_TEXT_LIMIT): string[] {
  const pieces: string[] = [];
  for (const line of text.replace(/\r\n?/g, "\n").split("\n")) {
    pieces.push(...splitRaw(line, (s) => s, limit));
  }
  return pack(pieces, limit);
}

/** "Used: get_metrics, list_devices", or "" when no tool ran. */
export function toolSummary(names: string[], max = 6): string {
  const unique = [...new Set(names)];
  if (!unique.length) return "";
  const shown = unique.slice(0, max).join(", ");
  return `Used: ${shown}${unique.length > max ? `, +${unique.length - max} more` : ""}`;
}

// ── Commands ────────────────────────────────────────────────────────────────

export interface BotCommand {
  name: string;
  args: string;
}

/**
 * "/link@ZenstierBot ABCD-EFGH" -> { name: "link", args: "ABCD-EFGH" }.
 * Returns null for plain text and for commands addressed to another bot.
 */
export function parseCommand(text: string, botUsername: string): BotCommand | null {
  const match = /^\/([A-Za-z0-9_]{1,32})(?:@([A-Za-z0-9_]{1,64}))?(?:\s+([\s\S]*))?$/.exec(text.trim());
  if (!match) return null;
  if (match[2] && match[2].toLowerCase() !== botUsername.toLowerCase()) return null;
  return { name: match[1]!.toLowerCase(), args: (match[3] ?? "").trim() };
}

// ── Link codes ──────────────────────────────────────────────────────────────

/** No 0/O, 1/I/L: codes are read off a screen and typed on a phone. */
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
export const LINK_CODE_LENGTH = 8;

/** 31^8 ≈ 8.5e11 codes; with a 10-minute life and rate-limited guesses. */
export function generateLinkCode(): string {
  let code = "";
  for (let i = 0; i < LINK_CODE_LENGTH; i++) code += CODE_ALPHABET[randomInt(CODE_ALPHABET.length)];
  return code;
}

/** "ABCD-EFGH" for display; also valid as a Telegram /start parameter. */
export function formatLinkCode(code: string): string {
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

/** Canonical code from what a person typed, or null if it cannot be one. */
export function normalizeLinkCode(input: string): string | null {
  const code = input.toUpperCase().replace(/[\s-]/g, "");
  if (code.length !== LINK_CODE_LENGTH) return null;
  for (const ch of code) if (!CODE_ALPHABET.includes(ch)) return null;
  return code;
}

// ── Callback data ───────────────────────────────────────────────────────────

export type CallbackAction = "run" | "dismiss" | "approve" | "reject";
const ACTION_CODES: Record<CallbackAction, string> = { run: "r", dismiss: "d", approve: "a", reject: "x" };
const CODE_ACTIONS: Record<string, CallbackAction> = { r: "run", d: "dismiss", a: "approve", x: "reject" };

/** 128 bits, base64url: the server-side record's key. */
export function newCallbackNonce(): string {
  return randomBytes(16).toString("base64url");
}

function callbackMac(key: string | Buffer, nonce: string, code: string, exp: number, subject: string): string {
  return createHmac("sha256", key)
    .update(`z1|${nonce}|${code}|${exp}|${subject}`)
    .digest("base64url")
    .slice(0, 16);
}

/**
 * Callback data for one button: `z1.<nonce>.<action>.<exp>.<mac>`.
 *
 * The nonce names a single-use server-side record (who may press it, for
 * what); the MAC binds the action, expiry and the subject it was sent to
 * (the gateway passes "<teamId>:<telegramUserId>"), so forged or edited data,
 * or a press by anyone else or on another team's bot, is refused before the
 * record is even read. Neither carries a database id.
 */
export function signCallback(
  input: { nonce: string; action: CallbackAction; expiresAtSec: number; subject: string },
  key: string | Buffer,
): string {
  const code = ACTION_CODES[input.action];
  const exp = Math.floor(input.expiresAtSec);
  const data = `z1.${input.nonce}.${code}.${exp.toString(36)}.${callbackMac(key, input.nonce, code, exp, input.subject)}`;
  if (Buffer.byteLength(data) > CALLBACK_DATA_LIMIT) throw new Error("callback data too long");
  return data;
}

export type CallbackVerdict =
  | { ok: true; nonce: string; action: CallbackAction; expiresAtSec: number }
  | { ok: false; reason: "malformed" | "bad_signature" | "expired" };

export function verifyCallback(
  data: string,
  subject: string,
  key: string | Buffer,
  nowSec: number = Date.now() / 1000,
): CallbackVerdict {
  if (typeof data !== "string" || data.length > CALLBACK_DATA_LIMIT) return { ok: false, reason: "malformed" };
  const parts = data.split(".");
  if (parts.length !== 5 || parts[0] !== "z1") return { ok: false, reason: "malformed" };
  const [, nonce, code, exp36, mac] = parts as [string, string, string, string, string];
  const action = CODE_ACTIONS[code];
  if (!action || !/^[A-Za-z0-9_-]{22}$/.test(nonce) || !/^[0-9a-z]{1,10}$/.test(exp36) || !/^[A-Za-z0-9_-]{16}$/.test(mac)) {
    return { ok: false, reason: "malformed" };
  }
  const exp = parseInt(exp36, 36);
  const expected = Buffer.from(callbackMac(key, nonce, code, exp, subject));
  const given = Buffer.from(mac);
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) {
    return { ok: false, reason: "bad_signature" };
  }
  if (exp <= nowSec) return { ok: false, reason: "expired" };
  return { ok: true, nonce, action, expiresAtSec: exp };
}
