import NextAuth from "next-auth";
import type { Provider } from "next-auth/providers";
import type { Adapter } from "next-auth/adapters";
import Credentials from "next-auth/providers/credentials";
import { PrismaAdapter } from "@auth/prisma-adapter";
import { env, isOidcConfigured } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { credentialsSchema } from "@/server/modules/auth/auth.schema";
import { authenticateUser } from "@/server/modules/auth/auth.service";
import {
  clientIp,
  consumeRateLimit,
  isRateLimited,
  resetRateLimit,
} from "@/server/infrastructure/ratelimit/ratelimit";
import { logger } from "@/server/infrastructure/logger/logger";

/** Failed sign-in budget, per 15 minutes. */
const LOGIN_ACCOUNT_LIMIT = 8;
const LOGIN_IP_LIMIT = 20;
const LOGIN_WINDOW_MS = 15 * 60_000;

const baseAdapter = PrismaAdapter(prisma);
const adapter: Adapter = {
  ...baseAdapter,
  // Store the link only, never the provider's tokens. Zenstier does not call
  // the provider's APIs, so keeping access, refresh and id tokens would be a
  // stash of credentials with no purpose. This also drops vendor-specific
  // fields (Keycloak's `not-before-policy`) that the Account model has no
  // column for and would otherwise fail the insert.
  linkAccount: (account) =>
    baseAdapter.linkAccount!({
      userId: account.userId,
      type: account.type,
      provider: account.provider,
      providerAccountId: account.providerAccountId,
    }),
};

/**
 * Generic OpenID Connect, configured entirely from the environment. Who may
 * sign in through it is decided in the signIn callback, not here.
 */
const oidcProviders: Provider[] = isOidcConfigured
  ? [
      {
        id: "oidc",
        name: env.OIDC_NAME,
        type: "oidc",
        issuer: env.OIDC_ISSUER,
        clientId: env.OIDC_CLIENT_ID,
        clientSecret: env.OIDC_CLIENT_SECRET,
        checks: ["pkce", "state", "nonce"],
        authorization: { params: { scope: "openid email profile" } },
        // Linking by email is gated in checkSsoSignIn: it requires a verified
        // address. Without this flag Auth.js refuses every link outright, so
        // an existing password user could never adopt SSO.
        allowDangerousEmailAccountLinking: true,
        profile(profile) {
          return {
            id: String(profile.sub),
            name:
              (profile.name as string | undefined) ??
              (profile.preferred_username as string | undefined) ??
              null,
            // Accounts are keyed by lower-cased email everywhere else; a
            // provider returning "Alice@Example.com" must not create a second
            // account next to alice@example.com.
            email: (profile.email as string | undefined)?.trim().toLowerCase() ?? null,
            image: null,
          };
        },
      },
    ]
  : [];

export const { handlers, auth, signIn, signOut } = NextAuth({
  adapter,
  // The Credentials provider is incompatible with database sessions.
  session: { strategy: "jwt", maxAge: 60 * 60 * 24 * 7 },
  trustHost: true,
  pages: {
    signIn: "/login",
    // Refusals and provider errors land back on the sign-in form with
    // ?error=…, instead of Auth.js's unstyled built-in page.
    error: "/login",
  },
  providers: [
    Credentials({
      credentials: {
        email: { label: "Email", type: "email" },
        password: { label: "Password", type: "password" },
        totp: { label: "Two-factor code", type: "text" },
      },
      authorize: async (raw, request) => {
        const parsed = credentialsSchema.safeParse(raw);
        if (!parsed.success) return null;

        // Brute-force protection lives here rather than in the server action:
        // this callback is also reached by a direct POST to
        // /api/auth/callback/credentials, which bypasses any action.
        const ip = clientIp(new Headers(request?.headers ?? {}));
        const ipKey = `login:ip:${ip}`;
        const acctKey = `login:acct:${parsed.data.email}`;

        // Check before authenticating, and charge only on FAILURE. Counting
        // every attempt would lock out someone who simply signs in often.
        const [ipBlocked, acctBlocked] = await Promise.all([
          isRateLimited(ipKey, LOGIN_IP_LIMIT),
          isRateLimited(acctKey, LOGIN_ACCOUNT_LIMIT),
        ]);
        if (ipBlocked || acctBlocked) {
          logger.warn("login blocked by rate limit", {
            module: "auth",
            ip,
            email: parsed.data.email,
          });
          return null;
        }

        const user = await authenticateUser(
          parsed.data.email,
          parsed.data.password,
        );

        if (!user) {
          await Promise.all([
            consumeRateLimit(ipKey, LOGIN_IP_LIMIT, LOGIN_WINDOW_MS),
            consumeRateLimit(acctKey, LOGIN_ACCOUNT_LIMIT, LOGIN_WINDOW_MS),
          ]);
          return null;
        }

        // Password is right; now the second factor, if the account has one.
        const { verifySecondFactor } = await import(
          "@/server/modules/auth/totp.service"
        );
        if (!(await verifySecondFactor(user.id, parsed.data.totp ?? ""))) {
          // Counts as a failed attempt: otherwise the second factor could be
          // brute-forced for free once a password is known.
          await consumeRateLimit(acctKey, LOGIN_ACCOUNT_LIMIT, LOGIN_WINDOW_MS);
          logger.warn("second factor rejected", {
            module: "auth",
            email: parsed.data.email,
          });
          return null;
        }

        // A correct sign-in clears the account's failure budget.
        await resetRateLimit(acctKey);
        return { id: user.id, email: user.email, name: user.name };
      },
    }),
    ...oidcProviders,
  ],
  callbacks: {
    async signIn({ account, profile }) {
      if (account?.provider !== "oidc") return true;
      const { checkSsoSignIn } = await import("@/server/modules/auth/sso");
      const verdict = await checkSsoSignIn({
        providerAccountId: account.providerAccountId,
        email: profile?.email,
        emailVerified: profile?.email_verified,
      });
      return verdict === true ? true : `/login?error=${verdict}`;
    },
    jwt({ token, user }) {
      if (user) token.sub = user.id;
      return token;
    },
    session({ session, token }) {
      if (token.sub) session.user.id = token.sub;
      return session;
    },
  },
  events: {
    // Fired only by the adapter, i.e. a first SSO sign-in. The sign-up form
    // creates users directly and does this bookkeeping itself.
    async createUser({ user }) {
      if (!user.id || !user.email) return;
      const { onSsoUserCreated } = await import("@/server/modules/auth/sso");
      await onSsoUserCreated({ id: user.id, email: user.email, name: user.name ?? null });
    },
    async linkAccount({ user, account }) {
      if (account.provider !== "oidc" || !user.id) return;
      const { onSsoLinked } = await import("@/server/modules/auth/sso");
      await onSsoLinked(user.id);
    },
    async signIn({ user, account }) {
      if (account?.provider !== "oidc" || !user.id) return;
      const { onSsoSignIn } = await import("@/server/modules/auth/sso");
      await onSsoSignIn(user.id);
    },
  },
});
