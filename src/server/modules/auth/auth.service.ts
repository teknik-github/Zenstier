import "server-only";
import { Prisma } from "@/generated/prisma/client";
import { AuditAction } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { hashPassword, verifyPassword } from "./password";
import type { RegisterInput } from "./auth.schema";

const log = logger.child({ module: "auth" });

export class EmailAlreadyRegisteredError extends Error {
  constructor() {
    super("An account with that email already exists");
    this.name = "EmailAlreadyRegisteredError";
  }
}

export class RegistrationClosedError extends Error {
  constructor() {
    super(
      "Sign-up is disabled on this server. Ask an administrator for an invite.",
    );
    this.name = "RegistrationClosedError";
  }
}

/**
 * Decides whether a person whose address an identity provider has VERIFIED
 * may create an account (SSO sign-in; see sso.ts).
 *
 * Closing sign-up would otherwise break invites, since an invited person has
 * no account yet. For a verified address a pending invite to it is enough:
 * the provider has proven the person controls the mailbox the invite was for.
 * The password sign-up form proves nothing about the address, so it needs the
 * invite link itself (registerUser).
 */
export async function mayRegisterVerifiedEmail(email: string): Promise<boolean> {
  if (env.ALLOW_PUBLIC_REGISTRATION) return true;

  const invite = await prisma.teamInvite.findFirst({
    where: {
      email: email.toLowerCase(),
      acceptedAt: null,
      revokedAt: null,
      expiresAt: { gt: new Date() },
    },
    select: { id: true },
  });
  return Boolean(invite);
}

export class InviteMismatchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InviteMismatchError";
  }
}

export interface AuthenticatedUser {
  id: string;
  email: string;
  name: string | null;
}

/**
 * Creates a password account.
 *
 * With public sign-up closed, the only way in is an invite link: its secret
 * (the token in the URL, stored hashed) must name a pending invite for this
 * exact address. Knowing that someone was invited is not enough, since there
 * is no email verification to prove the registrant owns the address. The new
 * account then joins that team through the same single-use claim as any
 * invite, so the link cannot be used twice.
 */
export async function registerUser(
  input: RegisterInput,
  opts: { inviteToken?: string | null } = {},
): Promise<AuthenticatedUser> {
  const { acceptInvite, findUsableInvite, TeamError } = await import(
    "@/server/modules/teams/team.service"
  );
  let invite: Awaited<ReturnType<typeof findUsableInvite>> | null = null;
  if (opts.inviteToken) {
    try {
      invite = await findUsableInvite(opts.inviteToken);
    } catch (err) {
      if (err instanceof TeamError) throw new InviteMismatchError(err.message);
      throw err;
    }
    if (invite.email !== input.email.toLowerCase()) {
      throw new InviteMismatchError(
        `This invite was issued for ${invite.email}. Register with that address.`,
      );
    }
  }
  if (!env.ALLOW_PUBLIC_REGISTRATION && !invite) {
    throw new RegistrationClosedError();
  }

  const passwordHash = await hashPassword(input.password);

  let user: AuthenticatedUser;
  try {
    user = await prisma.user.create({
      data: {
        email: input.email,
        name: input.name,
        passwordHash,
      },
      select: { id: true, email: true, name: true },
    });
  } catch (err) {
    if (
      err instanceof Prisma.PrismaClientKnownRequestError &&
      err.code === "P2002"
    ) {
      throw new EmailAlreadyRegisteredError();
    }
    throw err;
  }

  await prisma.auditLog.create({
    data: {
      userId: user.id,
      action: AuditAction.USER_REGISTERED,
      targetType: "user",
      targetId: user.id,
      ...(invite ? { metadata: { inviteId: invite.id, teamId: invite.teamId } } : {}),
    },
  });

  // Every user owns a team from the moment they register; nothing in the
  // product is owned by a bare user account.
  const { ensurePersonalTeam } = await import(
    "@/server/modules/teams/team.service"
  );
  await ensurePersonalTeam(user.id, input.name);

  if (invite && opts.inviteToken) {
    // Bound to this account by the invite's single-use claim. Losing a race
    // for it leaves a plain account, which is what open sign-up would give.
    await acceptInvite(user.id, opts.inviteToken).catch((err) => {
      if (!(err instanceof TeamError)) throw err;
      log.warn("invite not accepted after registration", { userId: user.id, error: err.message });
    });
  }

  log.info("user registered", { userId: user.id, invited: Boolean(invite) });
  return user;
}

/**
 * Verifies credentials. Returns null on any failure — the caller must not
 * distinguish "no such user" from "wrong password" in its response.
 */
export async function authenticateUser(
  email: string,
  password: string,
): Promise<AuthenticatedUser | null> {
  const user = await prisma.user.findUnique({
    where: { email },
    select: { id: true, email: true, name: true, passwordHash: true },
  });

  if (!user?.passwordHash) {
    // Equalise timing against the hash comparison below.
    await verifyPassword(password, "$2a$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidinv");
    return null;
  }

  const ok = await verifyPassword(password, user.passwordHash);
  if (!ok) {
    log.warn("failed login", { email });
    return null;
  }

  return { id: user.id, email: user.email, name: user.name };
}
