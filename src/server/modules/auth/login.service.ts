import "server-only";
import { env } from "@/server/config/env";
import { logger } from "@/server/infrastructure/logger/logger";
import { clientAddress } from "@/server/infrastructure/net/client-ip";
import { checkInstanceBlocklist } from "@/server/modules/access/ip-policy";
import {
  recordLoginFailure,
  releaseLoginAttempt,
  reserveLoginAttempt,
  type LoginBucket,
} from "@/server/modules/access/lockout.service";
import { authenticateUser, type AuthenticatedUser } from "./auth.service";

const log = logger.child({ module: "auth" });

/** Failed sign-ins per source address, per 15 minutes. */
const LOGIN_IP_LIMIT = 20;
const LOGIN_WINDOW_MS = 15 * 60_000;

export type LoginOutcome =
  | { ok: true; user: AuthenticatedUser }
  /**
   * `invalid` covers unknown account, wrong password and wrong second factor
   * alike. `locked` is the same for real and made-up accounts, so neither
   * reveals whether the account exists.
   */
  | { ok: false; reason: "invalid" | "locked" | "rate_limited" | "ip_blocked"; ip: string | null };

/**
 * The address counters a sign-in from this address is charged to. An
 * unverified address is client-controlled (any X-Forwarded-For passes through
 * Next untouched when no trusted proxy is configured), so it also shares one
 * instance-wide bucket that cannot be dodged by changing the header.
 */
export function loginBuckets(address: { ip: string | null; trusted: boolean }): LoginBucket[] {
  const buckets: LoginBucket[] = [
    { key: `zenstier:rl:login:ip:${address.ip ?? "unknown"}`, limit: LOGIN_IP_LIMIT, windowMs: LOGIN_WINDOW_MS },
  ];
  if (!address.trusted && env.LOGIN_UNVERIFIED_LIMIT > 0) {
    buckets.push({
      key: "zenstier:rl:login:unverified",
      limit: env.LOGIN_UNVERIFIED_LIMIT,
      windowMs: LOGIN_WINDOW_MS,
    });
  }
  return buckets;
}

/**
 * The password sign-in decision, kept out of the Auth.js callback so the
 * access:verify script can drive it directly.
 *
 * Order matters: the blocklist, then an atomic reservation that charges the
 * address buckets and the account counter BEFORE the password is looked at
 * (so a burst of parallel guesses is cut at the limit, not after it), then
 * bcrypt and the second factor. A success refunds the charge, so someone who
 * signs in often is never locked out.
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

  const buckets = loginBuckets(address);
  const reservation = await reserveLoginAttempt(input.email, buckets, ip);
  if (reservation.kind === "locked") {
    log.warn("login refused: account locked", { ip, email: input.email });
    return { ok: false, reason: "locked", ip };
  }
  if (reservation.kind === "rate_limited") {
    log.warn("login blocked by rate limit", { ip, email: input.email });
    return { ok: false, reason: "rate_limited", ip };
  }

  const fail = async (): Promise<LoginOutcome> => {
    const lock = await recordLoginFailure(input.email, ip, reservation.attempt);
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

  await releaseLoginAttempt(input.email, buckets);
  return { ok: true, user };
}
