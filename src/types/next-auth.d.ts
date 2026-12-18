import type { DefaultSession } from "next-auth";

declare module "next-auth" {
  interface Session {
    user: {
      id: string;
    } & DefaultSession["user"];
    /**
     * Set instead of user.id while an SSO session still needs the account's
     * second factor (see modules/auth/sso.ts). getCurrentUser treats such a
     * session as signed out.
     */
    mfaPending?: { userId: string; nonce: string };
  }
}

export {};
