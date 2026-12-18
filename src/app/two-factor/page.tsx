import { redirect } from "next/navigation";
import { connection } from "next/server";
import { prisma } from "@/server/infrastructure/db/prisma";
import { getCurrentUser, getPendingSecondFactor } from "@/server/modules/auth/session";
import { SsoSecondFactorForm } from "@/components/security/sso-second-factor-form";

/**
 * The second step of an SSO sign-in for an account with 2FA. Outside
 * /login (the proxy bounces /login to /dashboard for anyone with a session
 * cookie) and outside /dashboard (whose layout needs a signed-in user).
 */
export default async function TwoFactorPage() {
  await connection();
  const pending = await getPendingSecondFactor();
  if (!pending) {
    redirect((await getCurrentUser()) ? "/dashboard" : "/login");
  }
  const user = await prisma.user.findUnique({
    where: { id: pending.userId },
    select: { email: true },
  });

  return (
    <div className="flex min-h-svh items-center justify-center bg-muted p-6">
      <SsoSecondFactorForm email={user?.email ?? ""} />
    </div>
  );
}
