"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { requireUser } from "@/server/modules/auth/session";
import { requestClientAddress } from "@/server/infrastructure/net/client-ip";
import {
  AccessPolicyError,
  updateTeamIpPolicy,
} from "@/server/modules/access/team-ip-policy.service";
import { LockoutError, unlockMember } from "@/server/modules/access/lockout.service";
import { revokeAllSessions } from "@/server/modules/access/sessions.service";
import { signOut } from "@/auth";
import { isStepUpRequired, requireStepUp } from "@/server/modules/auth/step-up";

export interface IpPolicyState {
  ok?: boolean;
  error?: string;
  /** The refusal can be overridden by ticking the lockout confirmation. */
  needsConfirmation?: boolean;
  /** A fresh authenticator code is needed first. */
  stepUp?: boolean;
}

const policySchema = z.object({
  allowlist: z.string().max(20_000),
  blocklist: z.string().max(20_000),
  confirmLockout: z.boolean(),
});

export async function updateTeamIpPolicyAction(
  _prev: IpPolicyState,
  formData: FormData,
): Promise<IpPolicyState> {
  const ctx = await requirePermission("team:manage_settings");
  const parsed = policySchema.safeParse({
    allowlist: formData.get("allowlist") ?? "",
    blocklist: formData.get("blocklist") ?? "",
    confirmLockout: formData.get("confirmLockout") === "on",
  });
  if (!parsed.success) return { error: "Invalid input" };

  try {
    await requireStepUp(ctx.user.id);
    await updateTeamIpPolicy(
      { userId: ctx.user.id, teamId: ctx.team.id },
      parsed.data,
      await requestClientAddress(),
    );
  } catch (err) {
    if (err instanceof AccessPolicyError) {
      return { error: err.message, needsConfirmation: err.needsConfirmation };
    }
    if (isStepUpRequired(err)) return { error: err.message, stepUp: true };
    throw err;
  }
  revalidatePath("/dashboard/team/settings");
  return { ok: true };
}

export async function unlockMemberAction(
  memberId: string,
): Promise<{ ok?: boolean; error?: string }> {
  const ctx = await requirePermission("team:manage_members");
  const parsed = z.string().min(1).max(64).safeParse(memberId);
  if (!parsed.success) return { error: "Invalid member" };
  try {
    await unlockMember(
      { userId: ctx.user.id, teamId: ctx.team.id, rank: ctx.role.rank },
      parsed.data,
    );
  } catch (err) {
    if (err instanceof LockoutError) return { error: err.message };
    throw err;
  }
  revalidatePath("/dashboard/team");
  return { ok: true };
}

/**
 * Ends every session of the caller, this one included, then signs this
 * browser out properly. Not team-scoped: sessions belong to the account.
 */
export async function revokeAllSessionsAction(): Promise<void> {
  const user = await requireUser();
  const { ip } = await requestClientAddress();
  await revokeAllSessions(user.id, ip);
  await signOut({ redirectTo: "/login?error=SessionEnded" });
}
