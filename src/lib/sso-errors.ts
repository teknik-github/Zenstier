const SSO_ERRORS: Record<string, string> = {
  SsoNoEmail: "Your sign-in provider did not share an email address.",
  SsoEmailUnverified:
    "Your sign-in provider has not verified your email address, so it cannot be matched to an account.",
  SessionEnded: "Your session has ended. Sign in again.",
  SsoNotInvited:
    "There is no account for that address and sign-up is closed. Ask an administrator for an invite.",
}

/** Auth.js error codes from a failed or refused SSO round trip. */
export function ssoErrorMessage(code: string | undefined): string | undefined {
  if (!code) return undefined
  return SSO_ERRORS[code] ?? "Sign-in failed. Try again, or use your password."
}
