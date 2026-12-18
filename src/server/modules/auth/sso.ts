import "server-only";
import { AuditAction } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { mayRegisterVerifiedEmail } from "./auth.service";

const log = logger.child({ module: "sso" });

export const SSO_PROVIDER_ID = "oidc";

/** Reasons a sign-in was refused, surfaced on /login?error=… */
export type SsoDenial = "SsoNoEmail" | "SsoEmailUnverified" | "SsoNotInvited";

export interface SsoAttempt {
  providerAccountId: string;
  email: string | null | undefined;
  /** The provider's `email_verified` claim, if it sent one. */
  emailVerified: unknown;
}

/**
 * Decides whether an SSO sign-in may proceed. Runs before Auth.js creates or
 * links anything.
 *
 * - An identity already linked to an account always signs in.
 * - Otherwise the email is the only thing tying the login to a person, so it
 *   must be verified. Linking an unverified address to an existing account
 *   would let anyone who can set that address at the provider take the
 *   account over.
 * - A brand-new person needs the same authorisation as the sign-up form
 *   (public sign-up, or a pending invite for that exact address), unless
 *   OIDC_AUTO_PROVISION says every user of this provider belongs here.
 */
export async function checkSsoSignIn(attempt: SsoAttempt): Promise<true | SsoDenial> {
  const linked = await prisma.account.findUnique({
    where: {
      provider_providerAccountId: {
        provider: SSO_PROVIDER_ID,
        providerAccountId: attempt.providerAccountId,
      },
    },
    select: { id: true },
  });
  if (linked) return true;

  const email = attempt.email?.trim().toLowerCase();
  if (!email) return "SsoNoEmail";

  const verified = attempt.emailVerified === true || env.OIDC_TRUST_EMAIL;
  if (!verified) {
    log.warn("sso sign-in refused: email not verified", { email });
    return "SsoEmailUnverified";
  }

  const existing = await prisma.user.findUnique({
    where: { email },
    select: { id: true },
  });
  if (existing) return true;

  if (env.OIDC_AUTO_PROVISION || (await mayRegisterVerifiedEmail(email))) return true;

  log.warn("sso sign-in refused: no account and sign-up closed", { email });
  return "SsoNotInvited";
}

/** First SSO sign-in created the account: same bookkeeping as the sign-up form. */
export async function onSsoUserCreated(user: { id: string; email: string; name: string | null }) {
  await prisma.auditLog.create({
    data: {
      userId: user.id,
      action: AuditAction.USER_REGISTERED,
      targetType: "user",
      targetId: user.id,
      metadata: { via: "sso" },
    },
  });
  const { ensurePersonalTeam } = await import("@/server/modules/teams/team.service");
  await ensurePersonalTeam(user.id, user.name ?? user.email.split("@")[0]!);
}

export async function onSsoLinked(userId: string) {
  await prisma.auditLog.create({
    data: {
      userId,
      action: AuditAction.USER_SSO_LINKED,
      targetType: "user",
      targetId: userId,
      metadata: { provider: env.OIDC_NAME },
    },
  });
}

export async function onSsoSignIn(userId: string) {
  await prisma.auditLog.create({
    data: {
      userId,
      action: AuditAction.USER_LOGIN,
      targetType: "user",
      targetId: userId,
      metadata: { via: "sso", provider: env.OIDC_NAME },
    },
  });
}

// ── Second factor after SSO ────────────────────────────────────────────────
//
// An SSO sign-in proves the provider's login, not Zenstier's second factor.
// For an account with 2FA, the session minted by the OIDC callback is held
// "pending" (a random nonce in the JWT) until the member enters a code on
// /two-factor. Pending sessions are refused by getCurrentUser, so every page,
// action and API route treats them as signed out, and requireUser sends them
// to /two-factor. Entering the code stores a marker for the nonce in Redis
// (for as long as a session lives), which the jwt callback checks; a Redis
// error keeps the session pending (fails closed).

const SSO_MFA_TTL_SECONDS = 60 * 60 * 24 * 7;
const ssoMfaKey = (nonce: string) => `zenstier:mfa:sso:${nonce}`;

/** A nonce for a new SSO session that still needs the second factor, or null. */
export async function beginSsoSecondFactor(userId: string): Promise<string | null> {
  const { hasTotp } = await import("./totp.service");
  if (!(await hasTotp(userId))) return null;
  const { randomUUID } = await import("node:crypto");
  return randomUUID();
}

/** Whether the second factor for this pending session has been entered. */
export async function isSsoSecondFactorDone(userId: string, nonce: string): Promise<boolean> {
  try {
    const { redis } = await import("@/server/infrastructure/events/bus");
    return (await redis().get(ssoMfaKey(nonce))) === userId;
  } catch {
    return false;
  }
}

export type SsoSecondFactorResult = "ok" | "invalid" | "locked" | "rate_limited";

/**
 * Checks the code for a pending SSO session. Charged to the same account
 * lockout and address buckets as a password sign-in (reserved before the
 * check), so the code cannot be brute-forced here. A recovery code works, for
 * someone who lost the device.
 */
export async function completeSsoSecondFactor(
  userId: string,
  nonce: string,
  code: string,
  address: { ip: string | null; trusted: boolean },
): Promise<SsoSecondFactorResult> {
  const user = await prisma.user.findUnique({ where: { id: userId }, select: { email: true } });
  if (!user) return "invalid";
  const { loginBuckets } = await import("./login.service");
  const { recordLoginFailure, releaseLoginAttempt, reserveLoginAttempt } = await import(
    "@/server/modules/access/lockout.service"
  );
  const buckets = loginBuckets(address);
  const reservation = await reserveLoginAttempt(user.email, buckets, address.ip);
  if (reservation.kind === "locked") return "locked";
  if (reservation.kind === "rate_limited") return "rate_limited";

  const { verifySecondFactor } = await import("./totp.service");
  if (!(await verifySecondFactor(userId, code.trim().slice(0, 64)))) {
    const lock = await recordLoginFailure(user.email, address.ip, reservation.attempt);
    return lock.locked ? "locked" : "invalid";
  }
  await releaseLoginAttempt(user.email, buckets);

  const { redis } = await import("@/server/infrastructure/events/bus");
  await redis().set(ssoMfaKey(nonce), userId, "EX", SSO_MFA_TTL_SECONDS);
  await prisma.auditLog.create({
    data: {
      userId,
      action: AuditAction.USER_STEP_UP,
      targetType: "user",
      targetId: userId,
      metadata: { via: "sso", provider: env.OIDC_NAME },
      ipAddress: address.ip,
    },
  });
  log.info("sso second factor completed", { userId });
  return "ok";
}
