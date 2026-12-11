import Link from "next/link";
import { connection } from "next/server";
import { prisma } from "@/server/infrastructure/db/prisma";
import { requireUser } from "@/server/modules/auth/session";
import { listTeamsForUser } from "@/server/modules/teams/team.service";
import { requestClientAddress } from "@/server/infrastructure/net/client-ip";
import { checkTeamIpAccess, ipDenialMessage } from "@/server/modules/access/ip-policy";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SwitchTeamButton } from "@/components/teams/switch-team-button";
import { logoutAction } from "@/app/_actions/auth";

/**
 * Where pages and Server Actions land when the active team refuses the
 * caller's address. Outside /dashboard, whose layout needs a team context,
 * and it never needs one itself: it re-evaluates every team from scratch so
 * the person can switch to one that still admits them.
 */
export default async function AccessDeniedPage() {
  await connection();
  const user = await requireUser();
  const [address, memberships, account] = await Promise.all([
    requestClientAddress(),
    listTeamsForUser(user.id),
    prisma.user.findUnique({ where: { id: user.id }, select: { activeTeamId: true } }),
  ]);

  const teams = memberships.map((m) => ({
    id: m.team.id,
    name: m.team.name,
    verdict: checkTeamIpAccess(m.team, address),
  }));
  // Same fallback as getTeamContext: the active team, else the oldest membership.
  const active = teams.find((t) => t.id === account?.activeTeamId) ?? teams[0];
  const others = teams.filter((t) => t !== active && t.verdict.allowed);

  const message =
    active && !active.verdict.allowed
      ? ipDenialMessage(
          address.ip,
          active.verdict.reason,
          active.verdict.scope === "instance" ? "server" : "team",
        )
      : null;

  return (
    <div className="flex min-h-svh items-center justify-center bg-muted p-6">
      <Card className="w-full max-w-md">
        <CardHeader>
          <CardTitle>{message ? "Access not allowed" : "Access restored"}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {message ? (
            <>
              <p className="text-sm">{message}</p>
              <p className="text-sm text-muted-foreground">
                Team: <span className="font-medium text-foreground">{active!.name}</span>. Ask
                someone who manages its settings to add your address, or
                connect from an allowed network.
              </p>
            </>
          ) : (
            <p className="text-sm text-muted-foreground">
              Your current address may use {active?.name ?? "your team"} again.
            </p>
          )}

          {!message && <Button render={<Link href="/dashboard" />}>Go to dashboard</Button>}

          {message && others.length > 0 && (
            <div className="space-y-2">
              <p className="text-sm font-medium">Switch to another team</p>
              <ul className="space-y-2">
                {others.map((t) => (
                  <li key={t.id} className="flex items-center justify-between gap-2 rounded-lg border p-2">
                    <span className="truncate text-sm">{t.name}</span>
                    <SwitchTeamButton teamId={t.id} />
                  </li>
                ))}
              </ul>
            </div>
          )}

          <form action={logoutAction}>
            <Button type="submit" variant="outline" size="sm">
              Sign out
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
