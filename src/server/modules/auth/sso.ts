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
