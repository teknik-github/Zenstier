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
 * Failures are counted in a fixed window. Reaching the threshold sets a lock
 * key with its own TTL and clears the counter, so the lock lasts exactly
 * LOGIN_LOCKOUT_MINUTES from the last failure that tripped it, however the
 * earlier failures were spread across the window.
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

const FAIL_SCRIPT = `
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
if n >= tonumber(ARGV[2]) then
  redis.call('SET', KEYS[2], ARGV[4], 'PX', ARGV[3])
  redis.call('DEL', KEYS[1])
  return n
end
return 0
`;

/**
 * Counts a failed attempt for the email. When it trips the lock, writes a
 * USER_ACCOUNT_LOCKED audit row in every team the account belongs to (none if
 * there is no such account). No email is sent: a lockout notification is a
 * way to spam a victim's inbox.
 */
export async function recordLoginFailure(
  rawEmail: string,
  ip: string | null,
): Promise<{ locked: boolean }> {
  const email = normalizeLoginEmail(rawEmail);
  const lockMs = env.LOGIN_LOCKOUT_MINUTES * 60_000;
  let failures = 0;
  try {
    failures = Number(
      await redis().eval(
        FAIL_SCRIPT,
        2,
        failuresKey(email),
        lockKey(email),
        String(env.LOGIN_LOCKOUT_WINDOW_MINUTES * 60_000),
        String(env.LOGIN_LOCKOUT_THRESHOLD),
        String(lockMs),
        String(Date.now() + lockMs),
      ),
    );
  } catch (err) {
    // accountLockedUntil fails closed, so a dead Redis already refuses logins.
    log.error("could not count failed sign-in", { error: String(err) });
    return { locked: false };
  }
  if (failures === 0) return { locked: false };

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
  return { locked: true };
}

/** A correct sign-in clears the failure count (but never an active lock). */
export async function clearLoginFailures(rawEmail: string): Promise<void> {
  try {
    await redis().del(failuresKey(normalizeLoginEmail(rawEmail)));
  } catch {
    /* best effort */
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
