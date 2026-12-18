import "server-only";
import { cache } from "react";
import { redirect } from "next/navigation";
import { auth } from "@/auth";

export interface SessionUser {
  id: string;
  email: string;
  name: string | null;
}

/**
 * Reads the current session. Deduplicated per request via React `cache` so
 * multiple callers in one render do not re-verify the JWT.
 */
const readSession = cache(async () => auth());

export const getCurrentUser = cache(async (): Promise<SessionUser | null> => {
  const session = await readSession();
  // A pending SSO session (second factor not yet entered) is not signed in.
  if (!session?.user?.id || session.mfaPending) return null;
  return {
    id: session.user.id,
    email: session.user.email ?? "",
    name: session.user.name ?? null,
  };
});

/**
 * The authorisation boundary. Every Server Action, Route Handler and protected
 * page must call this — the proxy is only an optimistic redirect.
 */
export async function requireUser(): Promise<SessionUser> {
  const user = await getCurrentUser();
  // Not straight to /login: the proxy let this request through, so it holds a
  // session cookie that decrypts but was refused here (signed out everywhere,
  // or the user is gone). The proxy would bounce /login back to /dashboard
  // forever; this route clears the cookie first.
  if (!user) {
    if (await getPendingSecondFactor()) redirect("/two-factor");
    redirect("/api/auth/session-ended");
  }
  return user;
}

/** The pending SSO second factor of this session, if any (for /two-factor). */
export async function getPendingSecondFactor(): Promise<{ userId: string; nonce: string } | null> {
  return (await readSession())?.mfaPending ?? null;
}

/** Same check for API routes, which must return 401 rather than redirect. */
export class UnauthorizedError extends Error {
  constructor() {
    super("Unauthorized");
    this.name = "UnauthorizedError";
  }
}

export async function requireApiUser(): Promise<SessionUser> {
  const user = await getCurrentUser();
  if (!user) throw new UnauthorizedError();
  return user;
}
