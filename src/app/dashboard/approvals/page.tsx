import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { listApprovalRequests } from "@/server/modules/approvals/approval.service";
import { describeRequest } from "@/server/modules/approvals/request-payload";
import {
  ApprovalList,
  type ApprovalRow,
} from "@/components/approvals/approval-list";

export default async function ApprovalsPage() {
  const ctx = await requirePermissionPage("command:read");

  const [requests, devices, groups] = await Promise.all([
    listApprovalRequests(ctx.team.id),
    prisma.device.findMany({
      where: { teamId: ctx.team.id },
      select: { deviceId: true, name: true },
    }),
    prisma.deviceGroup.findMany({
      where: { teamId: ctx.team.id },
      select: { id: true, name: true },
    }),
  ]);

  const deviceNames = new Map(devices.map((d) => [d.deviceId, d.name]));
  const groupNames = new Map(groups.map((g) => [g.id, g.name]));

  const rows: ApprovalRow[] = requests.map((r) => {
    const described = describeRequest(r);
    const isOwn = r.requesterId === ctx.user.id;
    return {
      id: r.id,
      kind: r.kind,
      command: r.command,
      title: described.title,
      details: described.details,
      deviceId: described.deviceId,
      // Only the requester can spend a terminal grant; show them the way in.
      grantUntil:
        isOwn && r.grantLive ? (r.grantExpiresAt?.toISOString() ?? null) : null,
      requester: r.requester.name ?? r.requester.email,
      isOwn,
      targets: r.targetDeviceIds.map((d) => deviceNames.get(d) ?? d),
      groupName: r.groupId ? (groupNames.get(r.groupId) ?? "a deleted group") : null,
      broadcast: r.useBroadcastTopic,
      reasons: r.reasons,
      reason: r.reason,
      viaApi: r.apiTokenId !== null,
      status: r.status,
      createdAt: r.createdAt.toISOString(),
      expiresAt: r.expiresAt.toISOString(),
      decidedBy: r.decidedBy ? (r.decidedBy.name ?? r.decidedBy.email) : null,
      decidedAt: r.decidedAt?.toISOString() ?? null,
      decisionNote: r.decisionNote,
      error: r.error,
    };
  });

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Commands, terminals, file transfers, agent updates and policy changes
        held by the team&apos;s approval policy. An approved request is carried
        out as the member who made it; an approved terminal lets only them open
        it. You cannot approve your own.
      </p>
      <ApprovalList
        rows={rows}
        canApprove={ctx.can("command:approve")}
        canApprovePolicy={ctx.can("command:approve") && ctx.can("team:manage_settings")}
      />
    </div>
  );
}
