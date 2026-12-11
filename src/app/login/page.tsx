import { connection } from "next/server"

import { LoginForm } from "@/components/login-form"
import { env, isOidcConfigured } from "@/server/config/env"
import { ssoErrorMessage } from "@/lib/sso-errors"

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string | string[] }>
}) {
  // CSP nonces are injected during server-side rendering, so this page must be
  // dynamic: a statically generated page has no request to take a nonce from.
  await connection()
  const { error } = await searchParams

  return (
    <div className="flex min-h-svh flex-col items-center justify-center bg-muted p-6 md:p-10">
      <div className="w-full max-w-sm md:max-w-3xl">
        <LoginForm
          sso={isOidcConfigured ? { name: env.OIDC_NAME } : undefined}
          ssoError={ssoErrorMessage(typeof error === "string" ? error : undefined)}
        />
      </div>
    </div>
  )
}
