import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { aiEndpointHost, isAiConfigured } from "@/server/config/env";
import { AiConsole } from "@/components/ai/ai-console";
import { listGroups } from "@/server/modules/devices/group.service";
import { effectiveModel, getAiSettings } from "@/server/modules/ai/settings.service";
import type { DeviceRow } from "@/components/devices/device-manager";

export default async function AiPage({ searchParams }: PageProps<"/dashboard/ai">) {
  const ctx = await requirePermissionPage("ai:use");
  const params = await searchParams;
  // Only ever opens the member's own session; others load as "not found".
  const initialSessionId = typeof params.session === "string" ? params.session.slice(0, 64) : null;

  const [devices, groups, settings] = await Promise.all([
    prisma.device.findMany({
      where: { teamId: ctx.team.id },
      orderBy: [{ status: "asc" }, { name: "asc" }],
    }),
    listGroups(ctx.team.id),
    getAiSettings(ctx.team.id),
  ]);

  const rows: DeviceRow[] = devices.map((d) => ({
    deviceId: d.deviceId,
    name: d.name,
    status: d.status,
    lastSeenAt: d.lastSeenAt?.toISOString() ?? null,
    hostname: d.hostname,
    osName: d.osName,
    osVersion: d.osVersion,
    kernel: d.kernel,
    arch: d.arch,
    agentVersion: d.agentVersion,
    enrolled: true,
    groupId: d.groupId,
  }));

  return (
    <div className="flex flex-1 flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        The assistant investigates with read-only tools, remembers what you
        tell it, and proposes commands. It cannot execute anything: a proposal
        runs only when you click Run, through your own permissions, the
        team&apos;s approval policy, the rate limit and the audit log.
      </p>
      <AiConsole
        devices={rows}
        groups={groups.map((g) => ({
          id: g.id,
          name: g.name,
          deviceCount: g.devices.length,
        }))}
        canExecute={ctx.can("command:execute")}
        configured={isAiConfigured}
        endpointHost={aiEndpointHost}
        model={effectiveModel(settings)}
        initialSessionId={initialSessionId}
      />
    </div>
  );
}
