import "server-only";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  consumeRateLimit,
  isRateLimited,
} from "@/server/infrastructure/ratelimit/ratelimit";
import { clientAddress } from "@/server/infrastructure/net/client-ip";
import { checkInstanceBlocklist } from "@/server/modules/access/ip-policy";
import {
  accountLockedUntil,
  clearLoginFailures,
  recordLoginFailure,
} from "@/server/modules/access/lockout.service";
import { authenticateUser, type AuthenticatedUser } from "./auth.service";

const log = logger.child({ module: "auth" });

/** Failed sign-ins per source address, per 15 minutes. */
const LOGIN_IP_LIMIT = 20;
const LOGIN_IP_WINDOW_MS = 15 * 60_000;

export type LoginOutcome =
  | { ok: true; user: AuthenticatedUser }
  /**
   * `invalid` covers unknown account, wrong password and wrong second factor
   * alike. `locked` is the same for real and made-up accounts, so neither
   * reveals whether the account exists.
   */
  | { ok: false; reason: "invalid" | "locked" | "rate_limited" | "ip_blocked"; ip: string | null };

/**
 * The password sign-in decision, kept out of the Auth.js callback so the
 * access:verify script can drive it directly.
 *
 * Order matters: the address checks and the lock come before the password
 * is even looked at, and only failures are charged, so someone who signs in
 * often is never locked out.
 */
export async function attemptPasswordLogin(
  input: { email: string; password: string; totp?: string },
  requestHeaders: Headers,
): Promise<LoginOutcome> {
  const address = clientAddress(requestHeaders);
  const ip = address.ip;

  if (!checkInstanceBlocklist(address).allowed) {
    log.warn("login refused: blocked address", { ip, email: input.email });
    return { ok: false, reason: "ip_blocked", ip };
  }

  const ipKey = `login:ip:${ip ?? "unknown"}`;
  const [ipLimited, lockedUntil] = await Promise.all([
    isRateLimited(ipKey, LOGIN_IP_LIMIT),
    accountLockedUntil(input.email),
  ]);
  if (lockedUntil) {
    log.warn("login refused: account locked", { ip, email: input.email });
    return { ok: false, reason: "locked", ip };
  }
  if (ipLimited) {
    log.warn("login blocked by rate limit", { ip, email: input.email });
    return { ok: false, reason: "rate_limited", ip };
  }

  const fail = async (): Promise<LoginOutcome> => {
    const [, lock] = await Promise.all([
      consumeRateLimit(ipKey, LOGIN_IP_LIMIT, LOGIN_IP_WINDOW_MS),
      recordLoginFailure(input.email, ip),
    ]);
    return { ok: false, reason: lock.locked ? "locked" : "invalid", ip };
  };

  const user = await authenticateUser(input.email, input.password);
  if (!user) return fail();

  // Counts as a failed attempt: otherwise the second factor could be
  // brute-forced for free once a password is known.
  const { verifySecondFactor } = await import("./totp.service");
  if (!(await verifySecondFactor(user.id, input.totp ?? ""))) {
    log.warn("second factor rejected", { email: input.email });
    return fail();
  }

  await clearLoginFailures(input.email);
  return { ok: true, user };
}
