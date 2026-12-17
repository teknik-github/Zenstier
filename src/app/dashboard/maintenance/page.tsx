import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { listGroups } from "@/server/modules/devices/group.service";
import {
  creatorLabel,
  cronFns,
  listSuppressions,
  listWindows,
} from "@/server/modules/maintenance/maintenance.service";
import { isExpired, openOccurrence, upcomingOccurrences, windowCovers } from "@/lib/maintenance";
import {
  MaintenanceManager,
  type SuppressionRow,
  type WindowRow,
} from "@/components/maintenance/maintenance-manager";

/** `datetime-local` value for a UTC instant. */
function local(d: Date | null) {
  return d ? d.toISOString().slice(0, 16) : "";
}

export default async function MaintenancePage() {
  // Reading windows is part of reading the fleet; changing them is gated.
  const ctx = await requirePermissionPage("device:read");
  const now = new Date();

  const [windows, devices, groups, suppressions] = await Promise.all([
    listWindows(ctx.team.id),
    prisma.device.findMany({
      where: { teamId: ctx.team.id },
      orderBy: { name: "asc" },
      select: { id: true, deviceId: true, name: true, groupId: true },
    }),
    listGroups(ctx.team.id),
    listSuppressions(ctx.team.id, 100),
  ]);

  const deviceById = new Map(devices.map((d) => [d.id, d]));
  const groupName = new Map(groups.map((g) => [g.id, g.name]));
  const heldBy = new Map<string, number>();
  for (const s of suppressions) {
    if (s.windowId) heldBy.set(s.windowId, (heldBy.get(s.windowId) ?? 0) + s.count);
  }

  const rows: WindowRow[] = windows.map((w) => {
    const open = openOccurrence(w, now, cronFns);
    const covered = devices.filter((d) => windowCovers(w, { id: d.id, groupIds: d.groupId ? [d.groupId] : [] }));
    return {
      id: w.id,
      name: w.name,
      description: w.description,
      scope: w.scope,
      targets:
        w.scope === "ALL"
          ? ["All devices"]
          : w.scope === "GROUPS"
            ? w.groupIds.map((g) => groupName.get(g) ?? "a deleted group")
            : w.deviceIds.map((d) => deviceById.get(d)?.name ?? "a deleted device"),
      devicesCovered: covered.length,
      kind: w.kind,
      cron: w.cron,
      durationMinutes: w.durationMinutes,
      startsAt: w.startsAt?.toISOString() ?? null,
      endsAt: w.endsAt?.toISOString() ?? null,
      until: w.until?.toISOString() ?? null,
      enabled: w.enabled,
      suppressAlerts: w.suppressAlerts,
      createdBy: creatorLabel(w),
      createdAt: w.createdAt.toISOString(),
      updatedAt: w.updatedAt.toISOString(),
      openUntil: open?.end.toISOString() ?? null,
      expired: isExpired(w, now),
      upcoming: upcomingOccurrences(w, now, cronFns, 3).map((o) => ({
        start: o.start.toISOString(),
        end: o.end.toISOString(),
      })),
      heldAlerts: heldBy.get(w.id) ?? 0,
      form: {
        groupIds: w.groupIds.filter((g) => groupName.has(g)),
        deviceIds: w.deviceIds.flatMap((d) => {
          const device = deviceById.get(d);
          return device ? [device.deviceId] : [];
        }),
        startsAt: local(w.startsAt),
        endsAt: local(w.endsAt),
        until: local(w.until),
      },
    };
  });

  const suppressionRows: SuppressionRow[] = suppressions.map((s) => ({
    id: s.id,
    windowName: s.windowName,
    windowDeleted: s.windowId === null,
    ruleName: s.ruleName,
    metric: s.metric,
    deviceName: s.deviceName,
    count: s.count,
    firstAt: s.firstAt.toISOString(),
    lastAt: s.lastAt.toISOString(),
    detail: s.lastDetail,
  }));

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Planned periods of disruption, in UTC. While a window is open, alerts on
        the devices it covers are held back and recorded, and fire once it
        closes if the condition still holds. Schedules and rollouts marked
        &ldquo;maintenance windows only&rdquo; act only inside one. Commands you
        run by hand are never blocked.
      </p>
      <MaintenanceManager
        windows={rows}
        suppressions={suppressionRows}
        devices={devices.map((d) => ({ deviceId: d.deviceId, name: d.name }))}
        groups={groups.map((g) => ({ id: g.id, name: g.name, deviceCount: g.devices.length }))}
        canManage={ctx.can("maintenance:manage")}
      />
    </div>
  );
}
