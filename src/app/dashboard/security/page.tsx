import { requireUser } from "@/server/modules/auth/session";
import { totpStatus } from "@/server/modules/auth/totp.service";
import { TotpSettings } from "@/components/security/totp-settings";
import { SessionSettings } from "@/components/security/session-settings";
import { TelegramLinkSettings } from "@/components/telegram/telegram-link-settings";
import { getTeamContext } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { isAiConfigured } from "@/server/config/env";
import { getLinkView } from "@/server/modules/telegram/gateway.service";

/** The Telegram card for the active team; absent when the team context is refused. */
async function telegramCard() {
  if (!isAiConfigured) return null;
  const ctx = await getTeamContext().catch(() => null);
  if (!ctx) return null;
  const [gateway, link, team] = await Promise.all([
    prisma.telegramGateway.findUnique({ where: { teamId: ctx.team.id }, select: { botUsername: true, enabled: true } }),
    getLinkView(ctx.user.id, ctx.team.id),
    prisma.team.findUniqueOrThrow({ where: { id: ctx.team.id }, select: { ipAllowlist: true } }),
  ]);
  return (
    <TelegramLinkSettings
      teamName={ctx.team.name}
      botUsername={gateway?.enabled ? gateway.botUsername : null}
      link={link}
      canApprove={ctx.can("command:approve")}
      ipRestricted={team.ipAllowlist.length > 0}
    />
  );
}

export default async function SecurityPage() {
  const user = await requireUser();
  const [status, telegram] = await Promise.all([totpStatus(user.id), telegramCard()]);

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Security settings for {user.email}.
      </p>
      <TotpSettings
        enabled={status.enabled}
        backupCodesRemaining={status.backupCodesRemaining}
        hasPassword={status.hasPassword}
      />
      <SessionSettings />
      {telegram}
    </div>
  );
}
