import "server-only";
import { prisma } from "@/server/infrastructure/db/prisma";
import { beginSsoSecondFactor, isSsoSecondFactorDone } from "./sso";

/**
 * The Auth.js jwt and session callbacks, outside src/auth.ts so the verify
 * scripts can drive them without loading Auth.js.
 *
 * Types are structural on purpose: Auth.js's JWT is a string-keyed record.
 */
type Token = Record<string, unknown> & { sub?: string };

/**
 * Runs on every session read. Each token carries the sessionVersion it was
 * issued under; "sign out everywhere" bumps the stored value, and a token
 * that no longer matches (or whose user is gone) is refused. Tokens from
 * before the column existed carry none and read as 0.
 *
 * An SSO sign-in for an account with 2FA is held: the token gets `mfa`, a
 * nonce, and stays pending until /two-factor stores a marker for it (see
 * modules/auth/sso.ts). Password sign-ins checked the code in authorize().
 */
export async function sessionJwt<T extends Token>({
  token,
  user,
  account,
}: {
  token: T;
  user?: { id?: string | null } | null;
  account?: { provider: string } | null;
}): Promise<T | null> {
  if (user?.id) {
    token.sub = user.id;
    const row = await prisma.user.findUnique({
      where: { id: user.id },
      select: { sessionVersion: true },
    });
    (token as Token).sv = row?.sessionVersion ?? 0;
    delete (token as Token).mfa;
    if (account?.provider === "oidc") {
      const nonce = await beginSsoSecondFactor(user.id);
      if (nonce) (token as Token).mfa = nonce;
    }
    return token;
  }
  if (!token.sub) return token;
  const row = await prisma.user.findUnique({
    where: { id: token.sub },
    select: { sessionVersion: true },
  });
  if (!row || row.sessionVersion !== (typeof token.sv === "number" ? token.sv : 0)) {
    return null;
  }
  if (typeof token.mfa === "string" && (await isSsoSecondFactorDone(token.sub, token.mfa))) {
    delete (token as Token).mfa;
  }
  return token;
}

/**
 * A pending session gets `mfaPending` and deliberately no `user.id`: every
 * auth check reads the id, so it is signed out everywhere but /two-factor.
 */
export function sessionFromToken<S extends { user: { id: string }; mfaPending?: { userId: string; nonce: string } }>(
  session: S,
  token: Token,
): S {
  if (token.sub && typeof token.mfa === "string") {
    session.mfaPending = { userId: token.sub, nonce: token.mfa };
  } else if (token.sub) {
    session.user.id = token.sub;
  }
  return session;
}
