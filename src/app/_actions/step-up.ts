"use server";

import { requireUser } from "@/server/modules/auth/session";
import { grantStepUp } from "@/server/modules/auth/step-up";

export interface StepUpState {
  ok?: boolean;
  error?: string;
}

/**
 * Exchanges a current authenticator code for a short-lived step-up grant
 * (a cookie on this browser). The sensitive action is then retried by the
 * caller; see modules/auth/step-up.ts.
 */
export async function stepUpAction(code: string): Promise<StepUpState> {
  const user = await requireUser();
  if (typeof code !== "string" || code.length > 16) return { error: "Enter the 6-digit code" };
  switch (await grantStepUp(user.id, code)) {
    case "ok":
      return { ok: true };
    case "rate_limited":
      return { error: "Too many wrong codes. Try again in 15 minutes." };
    case "not_enrolled":
      return { error: "Two-factor authentication is not enabled on this account" };
    default:
      return { error: "That code is not valid, or was already used. Wait for the next one." };
  }
}
