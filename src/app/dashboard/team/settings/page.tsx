import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { TeamSettings } from "@/components/teams/team-settings";
import { AuditSinks } from "@/components/teams/audit-sinks";
import { listSinks } from "@/server/modules/audit/audit-sink.service";
import { ApprovalPolicySettings } from "@/components/approvals/approval-policy-settings";
import { getApprovalPolicy } from "@/server/modules/approvals/approval.service";
import { IpAccessSettings } from "@/components/teams/ip-access-settings";
import { CredentialRotationSettings } from "@/components/teams/credential-rotation-settings";
import { credentialRotationSummary } from "@/server/modules/devices/credential-rotation";
import { getTeamIpPolicy } from "@/server/modules/access/team-ip-policy.service";
import { DeviceIpDefaultSettings } from "@/components/teams/device-ip-default-settings";
import { brokerPolicyStatus } from "@/server/modules/devices/ip-policy";
import { AiSettingsCard } from "@/components/ai/ai-settings";
import { getAiSettings } from "@/server/modules/ai/settings.service";
import { monthTokens } from "@/server/modules/ai/usage.service";
import { aiEndpointHost, env, isAiConfigured } from "@/server/config/env";
import { TelegramGatewaySettings } from "@/components/telegram/telegram-gateway-settings";
import { getGatewayView } from "@/server/modules/telegram/gateway.service";
import {
  canVerifyClientAddress,
  requestClientAddress,
} from "@/server/infrastructure/net/client-ip";

export default async function TeamSettingsPage() {
  const ctx = await requirePermissionPage("team:read");
  const canManageSettings = ctx.can("team:manage_settings");
  const canManageNetwork = ctx.can("device:manage_network");

  const [
    deviceCount,
    memberCount,
    sinks,
    approvalPolicy,
    approverCount,
    ipPolicy,
    address,
    rotationTeam,
    rotationSummary,
    deviceNetwork,
    aiSettings,
    aiUsed,
    telegramGateway,
    teamIpAllowlist,
  ] = await Promise.all([
    prisma.device.count({ where: { teamId: ctx.team.id } }),
    prisma.teamMember.count({ where: { teamId: ctx.team.id } }),
    // Endpoint URLs can embed collector tokens, so only settings managers see them.
    canManageSettings ? listSinks(ctx.team.id) : Promise.resolve([]),
    getApprovalPolicy(ctx.team.id),
    prisma.teamMember.count({
      where: {
        teamId: ctx.team.id,
        role: { permissions: { has: "command:approve" } },
      },
    }),
    // Address ranges describe the team's network; only settings managers see them.
    canManageSettings ? getTeamIpPolicy(ctx.team.id) : null,
    requestClientAddress(),
    prisma.team.findUniqueOrThrow({
      where: { id: ctx.team.id },
      select: { credentialRotationDays: true },
    }),
    credentialRotationSummary(ctx.team.id),
    // Like the member IP lists, device address ranges are only shown to
    // those who may change them.
    canManageNetwork
      ? (async () => {
          const [team, inheriting, ownLists, status] = await Promise.all([
            prisma.team.findUniqueOrThrow({
              where: { id: ctx.team.id },
              select: { deviceAllowedCidrs: true },
            }),
            prisma.device.count({ where: { teamId: ctx.team.id, ipPolicyInherit: true } }),
            prisma.device.count({
              where: { teamId: ctx.team.id, ipPolicyInherit: false, NOT: { allowedCidrs: { isEmpty: true } } },
            }),
            brokerPolicyStatus(),
          ]);
          return {
            allowlist: team.deviceAllowedCidrs,
            inheriting,
            restricted: ownLists + (team.deviceAllowedCidrs.length ? inheriting : 0),
            brokerProblem: status && !status.ok ? (status.error ?? "unknown error") : (status?.loadError ?? null),
          };
        })()
      : null,
    getAiSettings(ctx.team.id),
    isAiConfigured ? monthTokens(ctx.team.id) : 0,
    // Only settings managers see the bot; the view never includes its token.
    canManageSettings ? getGatewayView(ctx.team.id) : null,
    prisma.team.findUniqueOrThrow({ where: { id: ctx.team.id }, select: { ipAllowlist: true } }),
  ]);

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Settings for {ctx.team.name}.
      </p>
      <TeamSettings
        team={ctx.team}
        deviceCount={deviceCount}
        memberCount={memberCount}
        canManageSettings={canManageSettings}
      >
        <ApprovalPolicySettings
          policy={approvalPolicy}
          approverCount={approverCount}
          canManage={canManageSettings}
        />
        {ipPolicy && (
          <IpAccessSettings
            allowlist={ipPolicy.allowlist}
            blocklist={ipPolicy.blocklist}
            currentIp={address.ip}
            canVerify={canVerifyClientAddress()}
            canManage={canManageSettings}
          />
        )}
        {deviceNetwork && (
          <DeviceIpDefaultSettings
            allowlist={deviceNetwork.allowlist}
            inheriting={deviceNetwork.inheriting}
            restricted={deviceNetwork.restricted}
            canManage={canManageNetwork}
            brokerProblem={deviceNetwork.brokerProblem}
          />
        )}
        {isAiConfigured && (
          <AiSettingsCard
            settings={aiSettings}
            defaultModel={env.AI_MODEL}
            endpointHost={aiEndpointHost ?? ""}
            allowedModels={env.AI_ALLOWED_MODELS}
            usedThisMonth={aiUsed}
            canManage={canManageSettings}
          />
        )}
        {isAiConfigured && canManageSettings && (
          <TelegramGatewaySettings
            gateway={telegramGateway}
            canManage={canManageSettings}
            ipRestricted={teamIpAllowlist.ipAllowlist.length > 0}
          />
        )}
        <CredentialRotationSettings
          days={rotationTeam.credentialRotationDays}
          summary={rotationSummary}
          canManage={canManageSettings}
          canRotate={ctx.can("device:rotate_credential")}
        />
        {canManageSettings && (
          <AuditSinks
            sinks={sinks.map((s) => ({
              id: s.id,
              name: s.name,
              url: s.url,
              enabled: s.enabled,
              cursorAt: s.cursorAt.toISOString(),
              deliveredCount: s.deliveredCount,
              lastAttemptAt: s.lastAttemptAt?.toISOString() ?? null,
              lastSuccessAt: s.lastSuccessAt?.toISOString() ?? null,
              lastError: s.lastError,
              consecutiveFailures: s.consecutiveFailures,
              nextAttemptAt: s.nextAttemptAt?.toISOString() ?? null,
            }))}
          />
        )}
      </TeamSettings>
    </div>
  );
}
