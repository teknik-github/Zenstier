import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { listGroups } from "@/server/modules/devices/group.service";
import {
  listPatchOverview,
  listPatchSchedules,
} from "@/server/modules/patches/patch.service";
import { PatchOverview, type PatchDeviceRow } from "@/components/patches/patch-overview";
import { PatchSchedules, type PatchScheduleRow } from "@/components/patches/patch-schedules";
import { PatchRuns, type PatchRunRow } from "@/components/patches/patch-runs";

/** Output shown per run: the end is where apt and dnf say what went wrong. */
const OUTPUT_TAIL = 4_000;

function tail(text: string | null): string {
  if (!text) return "";
  return text.length > OUTPUT_TAIL ? `…${text.slice(-OUTPUT_TAIL)}` : text;
}

export default async function PatchesPage() {
  const ctx = await requirePermissionPage("device:read");
  const canPatch = ctx.can("device:patch");
  const canReadRuns = ctx.can("command:read");

  const [devices, groups, schedules, runs] = await Promise.all([
    listPatchOverview(ctx.team.id),
    listGroups(ctx.team.id),
    canPatch ? listPatchSchedules(ctx.team.id) : Promise.resolve([]),
    canReadRuns
      ? prisma.command.findMany({
          where: { teamId: ctx.team.id, batch: { patchScope: { not: null } } },
          orderBy: { createdAt: "desc" },
          take: 20,
          include: {
            device: { select: { name: true, deviceId: true } },
            batch: { select: { patchScope: true } },
          },
        })
      : Promise.resolve([]),
  ]);

  const rows: PatchDeviceRow[] = devices.map((d) => {
    const f = d.facts?.collectedAt ? d.facts : null;
    const errors = (f?.errors ?? null) as Record<string, string> | null;
    return {
      deviceId: d.deviceId,
      name: d.name,
      status: d.status,
      os: [d.osName, d.osVersion].filter(Boolean).join(" ") || null,
      groupId: d.groupId,
      packageManager: f?.packageManager ?? null,
      pendingUpdates: f ? f.pendingUpdates : null,
      securityUpdates: f ? f.securityUpdates : null,
      rebootRequired: f ? f.rebootRequired : null,
      collectedAt: f?.collectedAt?.toISOString() ?? null,
      updatesError: errors?.updates ?? null,
    };
  });

  const names = Object.fromEntries(devices.map((d) => [d.deviceId, d.name]));
  const groupOptions = groups.map((g) => ({
    id: g.id,
    name: g.name,
    deviceCount: g.devices.length,
  }));

  const scheduleRows: PatchScheduleRow[] = schedules.map((s) => ({
    id: s.id,
    name: s.name,
    scope: s.patchScope === "all" ? "all" : "security",
    cron: s.cron,
    active: s.status === "ACTIVE",
    target: s.group ? `group: ${s.group.name}` : s.deviceIds.map((id) => names[id] ?? id).join(", "),
    nextRunAt: s.nextRunAt?.toISOString() ?? null,
    lastRunAt: s.lastRunAt?.toISOString() ?? null,
    lastStatus: s.lastStatus,
    maintenanceOnly: s.maintenanceOnly,
    pausedReason: s.pausedReason,
    waitingApprovalId: s.pendingApprovalId,
  }));

  const runRows: PatchRunRow[] = runs.map((c) => ({
    commandId: c.id,
    device: c.device.name,
    deviceId: c.device.deviceId,
    scope: c.batch?.patchScope === "all" ? "all" : c.batch?.patchScope === "packages" ? "packages" : "security",
    status: c.status,
    exitCode: c.exitCode,
    createdAt: c.createdAt.toISOString(),
    finishedAt: c.finishedAt?.toISOString() ?? null,
    error: c.error,
    stdout: tail(c.stdout),
    stderr: tail(c.stderr),
  }));

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Pending updates as each device last reported them. Installing runs a
        fixed command for the device&apos;s package manager, through the same
        dispatch path, rate limit and audit log as any other command. Reboots
        are left to you.
      </p>
      <PatchOverview devices={rows} groups={groupOptions} canPatch={canPatch} />
      {canPatch && (
        <PatchSchedules
          schedules={scheduleRows}
          devices={devices.map((d) => ({ deviceId: d.deviceId, name: d.name }))}
          groups={groupOptions}
        />
      )}
      {canReadRuns && <PatchRuns runs={runRows} />}
    </div>
  );
}
