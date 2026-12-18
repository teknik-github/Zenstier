import "server-only";
import { AuditAction } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { redis } from "@/server/infrastructure/events/bus";
import { logger } from "@/server/infrastructure/logger/logger";

const log = logger.child({ module: "access" });

/**
 * Per-account sign-in lockout.
 *
 * Keyed by the normalised email, never by user id, and applied whether or
 * not an account exists: the response to a locked address is the same for a
 * real account and a made-up one, so locking reveals nothing. The per-IP
 * limit in auth.ts is separate and still applies.
 *
 * Attempts are counted in a fixed window, charged before the password is
 * checked (reserveLoginAttempt) and refunded on success. Reaching the
 * threshold sets a lock key with its own TTL and clears the counter, so the
 * lock lasts exactly LOGIN_LOCKOUT_MINUTES from the failure that tripped it,
 * however the earlier failures were spread across the window.
 */

const failuresKey = (email: string) => `zenstier:rl:login:acct:${email}`;
const lockKey = (email: string) => `zenstier:lock:login:${email}`;

export function normalizeLoginEmail(email: string): string {
  return email.trim().toLowerCase();
}

/** Returns the lock expiry, or null. Fails CLOSED: a Redis error reads as locked. */
export async function accountLockedUntil(email: string): Promise<Date | null> {
  try {
    const value = await redis().get(lockKey(normalizeLoginEmail(email)));
    if (value === null) return null;
    const until = Number(value);
    return Number.isFinite(until) ? new Date(until) : new Date(Date.now() + 60_000);
  } catch {
    return new Date(Date.now() + 60_000);
  }
}

/** A fixed-window counter the sign-in reservation charges, e.g. per address. */
export interface LoginBucket {
  /** Full Redis key. */
  key: string;
  limit: number;
  windowMs: number;
}

export type LoginReservation =
  /** `attempt` is this attempt's number in the account's window, from 1. */
  | { kind: "ok"; attempt: number }
  | { kind: "locked" }
  | { kind: "rate_limited" };

/**
 * Charges an attempt to every counter BEFORE the password is checked, in one
 * atomic script, so parallel guesses cannot all pass a check that runs ahead
 * of a count that only lands after bcrypt. A success refunds the address
 * buckets and clears the account counter (releaseLoginAttempt), so someone
 * who signs in often is still never locked out.
 *
 * Order: an active lock refuses without charging anything; then each address
 * bucket (refused when over its limit, the account counter untouched); then
 * the account counter. Attempts past the threshold within one window are
 * refused outright and set the lock, so at most LOGIN_LOCKOUT_THRESHOLD
 * passwords per account are ever compared per window, however many arrive
 * at once.
 */
const RESERVE_SCRIPT = `
if redis.call('EXISTS', KEYS[1]) == 1 then return {0, 0} end
for i = 3, #KEYS do
  local limit = tonumber(ARGV[3 + (i - 3) * 2])
  local window = tonumber(ARGV[4 + (i - 3) * 2])
  local n = redis.call('INCR', KEYS[i])
  if n == 1 then redis.call('PEXPIRE', KEYS[i], window) end
  if n > limit then return {2, i} end
end
local n = redis.call('INCR', KEYS[2])
if n == 1 then redis.call('PEXPIRE', KEYS[2], ARGV[1]) end
if n > tonumber(ARGV[2]) then return {3, n} end
return {1, n}
`;

const RELEASE_SCRIPT = `
redis.call('DEL', KEYS[1])
for i = 2, #KEYS do
  local v = tonumber(redis.call('GET', KEYS[i]) or '0')
  if v > 0 then redis.call('DECR', KEYS[i]) end
end
return 1
`;

const LOCK_SCRIPT = `
local set = redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[1], 'NX')
redis.call('DEL', KEYS[1])
if set then return 1 end
return 0
`;

export async function reserveLoginAttempt(
  rawEmail: string,
  buckets: LoginBucket[],
  ip: string | null,
): Promise<LoginReservation> {
  const email = normalizeLoginEmail(rawEmail);
  let result: [number, number];
  try {
    result = (await redis().eval(
      RESERVE_SCRIPT,
      2 + buckets.length,
      lockKey(email),
      failuresKey(email),
      ...buckets.map((b) => b.key),
      String(env.LOGIN_LOCKOUT_WINDOW_MINUTES * 60_000),
      String(env.LOGIN_LOCKOUT_THRESHOLD),
      ...buckets.flatMap((b) => [String(b.limit), String(b.windowMs)]),
    )) as [number, number];
  } catch (err) {
    // Fail CLOSED: without the counters there is no brute-force limit.
    log.error("could not reserve a sign-in attempt", { error: String(err) });
    return { kind: "locked" };
  }
  const [code, n] = result.map(Number) as [number, number];
  if (code === 1) return { kind: "ok", attempt: n };
  if (code === 2) return { kind: "rate_limited" };
  if (code === 3) {
    // More attempts arrived in one window than the threshold allows. The
    // ones within it are still being checked; this one locks the account.
    await lockAccount(email, ip, n);
    return { kind: "locked" };
  }
  return { kind: "locked" };
}

/** A correct sign-in: refunds the address buckets, clears the failure count (never a lock). */
export async function releaseLoginAttempt(rawEmail: string, buckets: LoginBucket[]): Promise<void> {
  try {
    await redis().eval(
      RELEASE_SCRIPT,
      1 + buckets.length,
      failuresKey(normalizeLoginEmail(rawEmail)),
      ...buckets.map((b) => b.key),
    );
  } catch {
    /* best effort: the charge simply stays until its window ends */
  }
}

/**
 * A failed attempt, already counted by reserveLoginAttempt. The one that
 * reaches the threshold locks the account and writes a USER_ACCOUNT_LOCKED
 * audit row in every team the account belongs to (none if there is no such
 * account). No email is sent: a lockout notification is a way to spam a
 * victim's inbox.
 */
export async function recordLoginFailure(
  rawEmail: string,
  ip: string | null,
  attempt: number,
): Promise<{ locked: boolean }> {
  if (attempt < env.LOGIN_LOCKOUT_THRESHOLD) return { locked: false };
  await lockAccount(normalizeLoginEmail(rawEmail), ip, attempt);
  return { locked: true };
}

/** Sets the lock (once per lock: SET NX) and audits it. */
async function lockAccount(email: string, ip: string | null, failures: number): Promise<void> {
  const lockMs = env.LOGIN_LOCKOUT_MINUTES * 60_000;
  let fresh = false;
  try {
    fresh =
      Number(
        await redis().eval(
          LOCK_SCRIPT,
          2,
          failuresKey(email),
          lockKey(email),
          String(lockMs),
          String(Date.now() + lockMs),
        ),
      ) === 1;
  } catch (err) {
    // accountLockedUntil and the reservation fail closed, so a dead Redis
    // already refuses sign-ins.
    log.error("could not lock account", { error: String(err) });
    return;
  }
  if (!fresh) return;

  log.warn("account locked after failed sign-ins", { email, ip, failures });
  const user = await prisma.user.findUnique({
    where: { email },
    select: { id: true, memberships: { select: { teamId: true } } },
  });
  if (user) {
    const metadata = { email, failures, minutes: env.LOGIN_LOCKOUT_MINUTES };
    const teams = user.memberships.map((m) => m.teamId);
    await prisma.auditLog.createMany({
      data: (teams.length ? teams : [null]).map((teamId) => ({
        userId: user.id,
        teamId,
        action: AuditAction.USER_ACCOUNT_LOCKED,
        targetType: "user",
        targetId: user.id,
        metadata,
        ipAddress: ip,
      })),
    });
  }
}

/** Lock expiries for several emails at once, for the members page. */
export async function lockedAccounts(emails: string[]): Promise<Map<string, Date>> {
  const out = new Map<string, Date>();
  if (emails.length === 0) return out;
  try {
    const normalized = emails.map(normalizeLoginEmail);
    const values = await redis().mget(...normalized.map(lockKey));
    values.forEach((v, i) => {
      if (v !== null) out.set(normalized[i]!, new Date(Number(v)));
    });
  } catch {
    /* the page renders without lock badges */
  }
  return out;
}

export class LockoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LockoutError";
  }
}

/**
 * Lifts a member's lock early. The authority rule is the one for every other
 * member action: only on someone ranked strictly below the actor.
 */
export async function unlockMember(
  actor: { userId: string; teamId: string; rank: number },
  memberId: string,
): Promise<void> {
  const member = await prisma.teamMember.findFirst({
    where: { id: memberId, teamId: actor.teamId },
    select: { userId: true, role: { select: { rank: true } }, user: { select: { email: true } } },
  });
  if (!member) throw new LockoutError("Member not found");
  if (member.role.rank >= actor.rank) {
    throw new LockoutError("You can only unlock members ranked below you");
  }

  const email = normalizeLoginEmail(member.user.email);
  const removed = await redis().del(lockKey(email), failuresKey(email));
  if (removed === 0) return;

  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.USER_ACCOUNT_UNLOCKED,
      targetType: "user",
      targetId: member.userId,
      metadata: { email },
    },
  });
}
