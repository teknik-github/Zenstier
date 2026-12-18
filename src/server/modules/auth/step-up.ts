import "server-only";
import { createHmac, timingSafeEqual } from "node:crypto";
import { cookies, headers } from "next/headers";
import { AuditAction } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { deriveKey } from "@/server/infrastructure/crypto/secret-box";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { hasTotp, verifyFreshTotp } from "./totp.service";

/**
 * Step-up: a fresh authenticator code before a sensitive action.
 *
 * A dashboard session lasts a week, so a session left open or taken over is
 * otherwise enough to approve requests, mint API tokens, widen roles, weaken
 * the approval policy or open the team's IP allowlist. For accounts with 2FA,
 * those actions (STEP_UP_ACTIONS) also need a grant no older than
 * STEP_UP_TTL_MS, obtained by entering a current code (verifyFreshTotp: an
 * authenticator code, spent like a sign-in; never a recovery code).
 *
 * The grant is an HMAC-signed, httpOnly, SameSite=Strict cookie naming the
 * user, their sessionVersion and an expiry. It belongs to this browser, not
 * to the account: another session of the same user gets nothing from it, and
 * "sign out everywhere" (which bumps sessionVersion) voids it. Accounts
 * without 2FA have nothing to step up with and pass unchanged; the Security
 * page and INSTALL.md push them to enrol.
 *
 * Enforced in the Server Actions (the session boundary), via requireStepUp.
 * Services stay callable by the worker, Telegram (which asks for its own
 * code) and the verify scripts.
 */

export const STEP_UP_TTL_MS = 10 * 60_000;
export const STEP_UP_COOKIE = "zenstier-step-up";
/** Wrong codes per account per 15 minutes before step-up is refused outright. */
const STEP_UP_ATTEMPTS = 6;

/** What needs a fresh code, for the docs and the dialog's wording. */
export const STEP_UP_ACTIONS = [
  "approve or reject a held request",
  "create an API token",
  "create, edit or delete a role, or change a member's role",
  "change the approval policy",
  "change the team's IP allow or block list",
] as const;

export class StepUpRequiredError extends Error {
  constructor() {
    super("Confirm it's you: enter a current code from your authenticator app.");
    this.name = "StepUpRequiredError";
  }
}

export function isStepUpRequired(err: unknown): err is StepUpRequiredError {
  return err instanceof Error && err.name === "StepUpRequiredError";
}

function mac(payload: string): Buffer {
  return createHmac("sha256", deriveKey("step-up-grant")).update(payload).digest();
}

/** The cookie value for a grant. Exported for the verify script. */
export function encodeStepUpGrant(userId: string, sessionVersion: number, expiresAt: number): string {
  const payload = Buffer.from(JSON.stringify({ u: userId, v: sessionVersion, e: expiresAt })).toString("base64url");
  return `${payload}.${mac(payload).toString("base64url")}`;
}

/** True when `value` is an unexpired grant for exactly this user and session version. */
export function checkStepUpGrant(
  value: string | undefined,
  userId: string,
  sessionVersion: number,
  now = Date.now(),
): boolean {
  if (!value || value.length > 1024) return false;
  const [payload, sig] = value.split(".");
  if (!payload || !sig) return false;
  const expected = mac(payload);
  const given = Buffer.from(sig, "base64url");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return false;
  try {
    const grant = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
      u?: unknown;
      v?: unknown;
      e?: unknown;
    };
    return (
      grant.u === userId &&
      grant.v === sessionVersion &&
      typeof grant.e === "number" &&
      grant.e > now &&
      // A grant can never outlive its TTL, whatever expiry it carries.
      grant.e <= now + STEP_UP_TTL_MS
    );
  } catch {
    return false;
  }
}

async function sessionVersionOf(userId: string): Promise<number | null> {
  const row = await prisma.user.findUnique({ where: { id: userId }, select: { sessionVersion: true } });
  return row?.sessionVersion ?? null;
}

async function cookieIsSecure(): Promise<boolean> {
  if (env.AUTH_URL?.startsWith("https:")) return true;
  return (await headers()).get("x-forwarded-proto") === "https";
}

export type StepUpResult = "ok" | "invalid" | "not_enrolled" | "rate_limited";

/**
 * Checks a step-up code and, when good, returns the grant value. No cookie
 * is touched, so the verify script can drive it; grantStepUp sets it.
 */
export async function issueStepUpGrant(
  userId: string,
  code: string,
): Promise<{ result: StepUpResult; grant?: string }> {
  if ((await consumeRateLimit(`step-up:${userId}`, STEP_UP_ATTEMPTS, 15 * 60_000)) > 0) {
    return { result: "rate_limited" };
  }
  const result = await verifyFreshTotp(userId, code.trim());
  if (result !== "ok") return { result };
  const version = await sessionVersionOf(userId);
  if (version === null) return { result: "invalid" };
  await prisma.auditLog.create({
    data: { userId, action: AuditAction.USER_STEP_UP, targetType: "user", targetId: userId },
  });
  logger.info("step-up granted", { module: "step-up", userId });
  return { result: "ok", grant: encodeStepUpGrant(userId, version, Date.now() + STEP_UP_TTL_MS) };
}

/**
 * Checks a code and, when it is good, sets the grant cookie on this
 * response. Server Actions only (cookies can only be set there).
 */
export async function grantStepUp(userId: string, code: string): Promise<StepUpResult> {
  const { result, grant } = await issueStepUpGrant(userId, code);
  if (result !== "ok" || !grant) return result;
  (await cookies()).set(STEP_UP_COOKIE, grant, {
    httpOnly: true,
    sameSite: "strict",
    secure: await cookieIsSecure(),
    path: "/",
    maxAge: STEP_UP_TTL_MS / 1000,
  });
  return "ok";
}

/** Whether `value` is a fresh grant for the user's current session version. */
export async function isStepUpGrantValid(userId: string, value: string | undefined): Promise<boolean> {
  if (!value) return false;
  const version = await sessionVersionOf(userId);
  return version !== null && checkStepUpGrant(value, userId, version);
}

/** Whether this request carries a fresh grant for the user. */
export async function hasFreshStepUp(userId: string): Promise<boolean> {
  return isStepUpGrantValid(userId, (await cookies()).get(STEP_UP_COOKIE)?.value);
}

/**
 * Guards a sensitive Server Action. Accounts with 2FA need a fresh grant;
 * the action maps the error to `{ stepUp: true }` so the browser can ask for
 * a code and retry.
 */
export async function requireStepUp(userId: string): Promise<void> {
  if (!(await hasTotp(userId))) return;
  if (await hasFreshStepUp(userId)) return;
  throw new StepUpRequiredError();
}
