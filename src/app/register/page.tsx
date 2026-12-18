import { connection } from "next/server"

import { LoginForm } from "@/components/login-form"
import { env, isOidcConfigured } from "@/server/config/env"
import { findUsableInvite, TeamError } from "@/server/modules/teams/team.service"

export default async function RegisterPage({
  searchParams,
}: {
  searchParams: Promise<{ invite?: string | string[] }>
}) {
  // See login/page.tsx: nonce injection requires dynamic rendering.
  await connection()
  const { invite: raw } = await searchParams
  const token = typeof raw === "string" && raw.length <= 200 ? raw : null

  // An invite link carries its secret; registering with it joins that team.
  let invite: { token: string; email: string; team: string; role: string } | null = null
  let inviteError: string | null = null
  if (token) {
    try {
      const found = await findUsableInvite(token)
      invite = { token, email: found.email, team: found.team.name, role: found.role.name }
    } catch (err) {
      if (!(err instanceof TeamError)) throw err
      inviteError = err.message
    }
  }

  const notice = invite
    ? `You were invited to join ${invite.team} as ${invite.role}. Create your account with ${invite.email}.`
    : inviteError
      ? `${inviteError}. Ask the person who invited you for a new link.`
      : env.ALLOW_PUBLIC_REGISTRATION
        ? undefined
        : "Sign-up is by invitation. Open the invite link you were sent to create your account."

  return (
    <div className="flex min-h-svh flex-col items-center justify-center bg-muted p-6 md:p-10">
      <div className="w-full max-w-sm md:max-w-3xl">
        <LoginForm
          mode="register"
          sso={isOidcConfigured ? { name: env.OIDC_NAME } : undefined}
          invite={invite ? { token: invite.token, email: invite.email } : undefined}
          notice={notice}
        />
      </div>
    </div>
  )
}
