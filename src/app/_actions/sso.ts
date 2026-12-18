"use server";

import { redirect } from "next/navigation";
import { requestClientAddress } from "@/server/infrastructure/net/client-ip";
import { getPendingSecondFactor } from "@/server/modules/auth/session";
import { completeSsoSecondFactor } from "@/server/modules/auth/sso";

export interface SsoSecondFactorState {
  error?: string;
}

/** Finishes an SSO sign-in that still needs the account's second factor. */
export async function completeSsoSecondFactorAction(
  _prev: SsoSecondFactorState,
  formData: FormData,
): Promise<SsoSecondFactorState> {
  const pending = await getPendingSecondFactor();
  if (!pending) redirect("/dashboard");
  const code = formData.get("code")?.toString() ?? "";
  if (!code.trim()) return { error: "Enter a code" };

  const result = await completeSsoSecondFactor(
    pending.userId,
    pending.nonce,
    code,
    await requestClientAddress(),
  );
  switch (result) {
    case "ok":
      redirect("/dashboard");
    case "locked":
      return { error: "Too many failed attempts for this account. Try again later." };
    case "rate_limited":
      return { error: "Too many attempts from your address. Try again later." };
    default:
      return { error: "That code is not valid, or was already used." };
  }
}
