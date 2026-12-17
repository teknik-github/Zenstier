import "server-only";
import { CronExpressionParser } from "cron-parser";
import { Prisma } from "@/generated/prisma/client";
import {
  AlertMetric,
  AuditAction,
  MaintenanceKind,
  MaintenanceScope,
} from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  MAINTENANCE_LIMITS,
  activeWindows,
  formatUtc,
  validateWindow,
  type ActiveWindow,
  type CronFns,
  type WindowSpec,
} from "@/lib/maintenance";

/**
 * Maintenance windows (team-owned). The timing rules are the pure functions
 * in src/lib/maintenance.ts; this module stores windows, resolves them for
 * devices, and records the alert firings they held back.
 *
 * Effects, each opt-in on the other side:
 *  - alert suppression (alert.service: evaluateAlerts, fireDeviceEventAlert)
 *    for windows with suppressAlerts;
 *  - change gating: schedules and rollouts with maintenanceOnly only act on
 *    devices inside any enabled window.
 * Interactive commands are never affected.
 */

const log = logger.child({ module: "maintenance" });

export class MaintenanceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MaintenanceError";
  }
}

/** UTC cron, like schedules. `prev` is inclusive of `at`. */
export const cronFns: CronFns = {
  prev(cron, at) {
    try {
      return CronExpressionParser.parse(cron, { tz: "UTC", currentDate: new Date(at.getTime() + 1) })
        .prev()
        .toDate();
    } catch {
      return null;
    }
  },
  next(cron, at) {
    try {
      return CronExpressionParser.parse(cron, { tz: "UTC", currentDate: at }).next().toDate();
    } catch {
      return null;
    }
  },
};

function assertCron(cron: string) {
  try {
    CronExpressionParser.parse(cron, { tz: "UTC" }).next();
  } catch (err) {
    throw new MaintenanceError(`Invalid cron expression: ${(err as Error).message}`);
  }
}

const windowSelect = {
  id: true,
  teamId: true,
  name: true,
  description: true,
  enabled: true,
  scope: true,
  groupIds: true,
  deviceIds: true,
  kind: true,
  startsAt: true,
  endsAt: true,
  cron: true,
  durationMinutes: true,
  until: true,
  suppressAlerts: true,
  createdById: true,
  createdAt: true,
  updatedAt: true,
  createdBy: { select: { name: true, email: true } },
} satisfies Prisma.MaintenanceWindowSelect;

export type StoredWindow = Prisma.MaintenanceWindowGetPayload<{ select: typeof windowSelect }> &
  WindowSpec;

export function creatorLabel(w: { createdBy: { name: string | null; email: string } | null }) {
  return w.createdBy ? (w.createdBy.name ?? w.createdBy.email) : "a former member";
}

export function listWindows(teamId: string): Promise<StoredWindow[]> {
  return prisma.maintenanceWindow.findMany({
    where: { teamId },
    orderBy: [{ enabled: "desc" }, { createdAt: "desc" }],
    select: windowSelect,
  });
}

function loadEnabled(teamId: string): Promise<StoredWindow[]> {
  return prisma.maintenanceWindow.findMany({
    where: { teamId, enabled: true },
    select: windowSelect,
  });
}

export interface DeviceRow {
  id: string;
  groupId: string | null;
}

const ref = (d: DeviceRow) => ({ id: d.id, groupIds: d.groupId ? [d.groupId] : [] });

/**
 * Loads each team's enabled windows once, for loops that ask about many
 * devices (alert evaluation, schedule runs, rollout ticks).
 */
export class MaintenanceLookup {
  private byTeam = new Map<string, Promise<StoredWindow[]>>();
  constructor(readonly now: Date = new Date()) {}

  windows(teamId: string) {
    let p = this.byTeam.get(teamId);
    if (!p) {
      p = loadEnabled(teamId);
      this.byTeam.set(teamId, p);
    }
    return p;
  }

  /** Every enabled window open for the device now (gating). */
  async active(teamId: string, device: DeviceRow): Promise<ActiveWindow<StoredWindow>[]> {
    return activeWindows(await this.windows(teamId), ref(device), this.now, cronFns);
  }

  /** The open window that silences the device's alerts, if any. */
  async suppressing(teamId: string, device: DeviceRow): Promise<ActiveWindow<StoredWindow> | null> {
    const open = await this.active(teamId, device);
    return open.find((a) => a.window.suppressAlerts) ?? null;
  }
}

/** Devices (by internal id) that are in maintenance now, with their windows. */
export async function maintenanceByDevice(
  teamId: string,
  devices: DeviceRow[],
  now: Date = new Date(),
): Promise<Map<string, ActiveWindow<StoredWindow>[]>> {
  const out = new Map<string, ActiveWindow<StoredWindow>[]>();
  if (devices.length === 0) return out;
  const windows = await loadEnabled(teamId);
  if (windows.length === 0) return out;
  for (const d of devices) {
    const open = activeWindows(windows, ref(d), now, cronFns);
    if (open.length > 0) out.set(d.id, open);
  }
  return out;
}

/** Plain summary of a device's maintenance state, safe to send to the browser. */
export function summarise(open: ActiveWindow<StoredWindow>[] | undefined) {
  if (!open?.length) return null;
  return {
    until: open[0]!.occurrence.end.toISOString(),
    suppressAlerts: open.some((a) => a.window.suppressAlerts),
    windows: open.map((a) => ({
      id: a.window.id,
      name: a.window.name,
      until: a.occurrence.end.toISOString(),
      createdBy: creatorLabel(a.window),
      suppressAlerts: a.window.suppressAlerts,
    })),
  };
}
export type MaintenanceSummary = NonNullable<ReturnType<typeof summarise>>;

// ── Suppressed firings ──────────────────────────────────────────────────────

/**
 * Records a firing a window held back. `newFiring` is false for a measured
 * rule whose breach was already counted (it is re-evaluated every minute);
 * then only lastAt moves. The first suppression per (window, rule, device)
 * is audited, so silencing is visible in the audit log without flooding it.
 */
export async function recordSuppression(input: {
  teamId: string;
  window: { id: string; name: string };
  rule: { id: string; name: string; metric: AlertMetric; userId: string };
  device: { id: string; name: string };
  detail?: string | null;
  newFiring: boolean;
  at: Date;
}) {
  const detail = input.detail ? input.detail.slice(0, 300) : null;
  const bump = () =>
    prisma.maintenanceSuppression.updateMany({
      where: { windowId: input.window.id, ruleId: input.rule.id, deviceId: input.device.id },
      data: {
        lastAt: input.at,
        ...(input.newFiring ? { count: { increment: 1 } } : {}),
        ...(detail ? { lastDetail: detail } : {}),
      },
    });
  if ((await bump()).count > 0) return;
  try {
    await prisma.maintenanceSuppression.create({
      data: {
        teamId: input.teamId,
        windowId: input.window.id,
        windowName: input.window.name,
        ruleId: input.rule.id,
        ruleName: input.rule.name,
        metric: input.rule.metric,
        deviceId: input.device.id,
        deviceName: input.device.name,
        count: 1,
        firstAt: input.at,
        lastAt: input.at,
        lastDetail: detail,
      },
    });
  } catch (err) {
    // Created concurrently (two events at once): count this one too.
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      await bump();
      return;
    }
    throw err;
  }
  log.info("alert suppressed by maintenance window", {
    rule: input.rule.name,
    device: input.device.name,
    window: input.window.name,
  });
  await prisma.auditLog.create({
    data: {
      // Attributed like ALERT_FIRED, to the rule's owner.
      userId: input.rule.userId,
      teamId: input.teamId,
      action: AuditAction.ALERT_SUPPRESSED,
      targetType: "alert_rule",
      targetId: input.rule.id,
      metadata: {
        name: input.rule.name,
        metric: input.rule.metric,
        device: input.device.name,
        window: input.window.name,
        windowId: input.window.id,
      },
    },
  });
}

export function listSuppressions(teamId: string, take = 50) {
  return prisma.maintenanceSuppression.findMany({
    where: { teamId },
    orderBy: { lastAt: "desc" },
    take,
  });
}

// ── Writes ──────────────────────────────────────────────────────────────────

export interface WindowInput {
  name: string;
  description?: string;
  scope: MaintenanceScope;
  groupIds?: string[];
  /** Public device ids, as the dashboard knows them. */
  devicePublicIds?: string[];
  kind: MaintenanceKind;
  startsAt?: Date | null;
  endsAt?: Date | null;
  cron?: string | null;
  durationMinutes?: number | null;
  until?: Date | null;
  enabled?: boolean;
  suppressAlerts?: boolean;
}

type Actor = { userId: string; teamId: string };

/** Re-resolves every client-supplied id against the team. */
async function resolveInput(teamId: string, input: WindowInput, now: Date) {
  const name = input.name.trim();
  if (!name) throw new MaintenanceError("Name is required");
  if (name.length > MAINTENANCE_LIMITS.nameMax) throw new MaintenanceError("Name is too long");
  const description = (input.description ?? "").trim();
  if (description.length > MAINTENANCE_LIMITS.descriptionMax) {
    throw new MaintenanceError("Description is too long");
  }

  let groupIds: string[] = [];
  let deviceIds: string[] = [];
  if (input.scope === MaintenanceScope.GROUPS) {
    const wanted = [...new Set(input.groupIds ?? [])];
    const groups = await prisma.deviceGroup.findMany({
      where: { teamId, id: { in: wanted } },
      select: { id: true },
    });
    if (groups.length !== wanted.length) throw new MaintenanceError("One or more groups are not in this team");
    groupIds = groups.map((g) => g.id);
  } else if (input.scope === MaintenanceScope.DEVICES) {
    const wanted = [...new Set(input.devicePublicIds ?? [])];
    const devices = await prisma.device.findMany({
      where: { teamId, deviceId: { in: wanted } },
      select: { id: true },
    });
    if (devices.length !== wanted.length) throw new MaintenanceError("One or more devices are not in this team");
    deviceIds = devices.map((d) => d.id);
  }

  const recurring = input.kind === MaintenanceKind.RECURRING;
  const spec = {
    scope: input.scope,
    groupIds,
    deviceIds,
    kind: input.kind,
    startsAt: recurring ? null : (input.startsAt ?? null),
    endsAt: recurring ? null : (input.endsAt ?? null),
    cron: recurring ? (input.cron?.trim() ?? null) : null,
    durationMinutes: recurring ? (input.durationMinutes ?? null) : null,
    until: recurring ? (input.until ?? null) : null,
  };
  const v = validateWindow(spec, now);
  if (!v.ok) throw new MaintenanceError(v.error);
  if (spec.cron) assertCron(spec.cron);

  return {
    name,
    description,
    ...spec,
    ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
    ...(input.suppressAlerts !== undefined ? { suppressAlerts: input.suppressAlerts } : {}),
  };
}

function timing(w: {
  kind: MaintenanceKind;
  startsAt: Date | null;
  endsAt: Date | null;
  cron: string | null;
  durationMinutes: number | null;
  until: Date | null;
}) {
  return w.kind === MaintenanceKind.ONE_OFF
    ? `${w.startsAt ? formatUtc(w.startsAt) : "?"} → ${w.endsAt ? formatUtc(w.endsAt) : "?"}`
    : `${w.cron} for ${w.durationMinutes} min${w.until ? ` until ${formatUtc(w.until)}` : ""}`;
}

function auditMeta(w: {
  name: string;
  scope: MaintenanceScope;
  groupIds: string[];
  deviceIds: string[];
  kind: MaintenanceKind;
  startsAt: Date | null;
  endsAt: Date | null;
  cron: string | null;
  durationMinutes: number | null;
  until: Date | null;
  suppressAlerts: boolean;
  enabled: boolean;
}) {
  return {
    name: w.name,
    scope: w.scope,
    targets: w.scope === "GROUPS" ? w.groupIds.length : w.scope === "DEVICES" ? w.deviceIds.length : null,
    timing: timing(w),
    suppressAlerts: w.suppressAlerts,
    enabled: w.enabled,
  };
}

export async function createWindow(actor: Actor, input: WindowInput, now: Date = new Date()) {
  const data = await resolveInput(actor.teamId, input, now);
  const created = await prisma.maintenanceWindow.create({
    data: { ...data, teamId: actor.teamId, createdById: actor.userId, updatedById: actor.userId },
  });
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.MAINTENANCE_WINDOW_CREATED,
      targetType: "maintenance_window",
      targetId: created.id,
      metadata: auditMeta(created),
    },
  });
  log.info("maintenance window created", { id: created.id, teamId: actor.teamId });
  return created;
}

async function findOwned(teamId: string, id: string) {
  const w = await prisma.maintenanceWindow.findFirst({ where: { id, teamId } });
  if (!w) throw new MaintenanceError("Maintenance window not found");
  return w;
}

export async function updateWindow(actor: Actor, id: string, input: WindowInput, now: Date = new Date()) {
  const before = await findOwned(actor.teamId, id);
  const data = await resolveInput(actor.teamId, input, now);
  const updated = await prisma.maintenanceWindow.update({
    where: { id: before.id },
    data: { ...data, updatedById: actor.userId },
  });
  const was = auditMeta(before);
  const is = auditMeta(updated);
  const changed = (Object.keys(is) as (keyof typeof is)[]).filter((k) => was[k] !== is[k]);
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.MAINTENANCE_WINDOW_UPDATED,
      targetType: "maintenance_window",
      targetId: id,
      metadata: { ...is, changed: changed.join(", ") || "nothing" },
    },
  });
  return updated;
}

export async function setWindowEnabled(actor: Actor, id: string, enabled: boolean) {
  const before = await findOwned(actor.teamId, id);
  const updated = await prisma.maintenanceWindow.update({
    where: { id: before.id },
    data: { enabled, updatedById: actor.userId },
  });
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.MAINTENANCE_WINDOW_UPDATED,
      targetType: "maintenance_window",
      targetId: id,
      metadata: { ...auditMeta(updated), changed: "enabled" },
    },
  });
  return updated;
}

/** Ends an open one-off window now, keeping it on record. */
export async function endWindowNow(actor: Actor, id: string, now: Date = new Date()) {
  const before = await findOwned(actor.teamId, id);
  if (before.kind !== MaintenanceKind.ONE_OFF || !before.endsAt || before.endsAt <= now) {
    throw new MaintenanceError("Only an open or upcoming one-off window can be ended");
  }
  const startsAt = before.startsAt && before.startsAt > now ? now : before.startsAt;
  const updated = await prisma.maintenanceWindow.update({
    where: { id: before.id },
    data: { endsAt: now, startsAt, updatedById: actor.userId },
  });
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.MAINTENANCE_WINDOW_UPDATED,
      targetType: "maintenance_window",
      targetId: id,
      metadata: { ...auditMeta(updated), changed: "ended early" },
    },
  });
  return updated;
}

export async function deleteWindow(actor: Actor, id: string) {
  const before = await findOwned(actor.teamId, id);
  await prisma.maintenanceWindow.delete({ where: { id: before.id } });
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.MAINTENANCE_WINDOW_DELETED,
      targetType: "maintenance_window",
      targetId: id,
      metadata: auditMeta(before),
    },
  });
}

/** "Start maintenance now for N hours" on one device or one group. */
export async function startMaintenanceNow(
  actor: Actor,
  target: { devicePublicId: string } | { groupId: string },
  hours: number,
  now: Date = new Date(),
) {
  if (!(MAINTENANCE_LIMITS.quickHours as readonly number[]).includes(hours)) {
    throw new MaintenanceError("Pick a duration from the list");
  }
  let label: string;
  let input: Pick<WindowInput, "scope" | "groupIds" | "devicePublicIds">;
  if ("groupId" in target) {
    const group = await prisma.deviceGroup.findFirst({
      where: { id: target.groupId, teamId: actor.teamId },
      select: { id: true, name: true },
    });
    if (!group) throw new MaintenanceError("Group not found");
    label = `group ${group.name}`;
    input = { scope: MaintenanceScope.GROUPS, groupIds: [group.id] };
  } else {
    const device = await prisma.device.findFirst({
      where: { deviceId: target.devicePublicId, teamId: actor.teamId },
      select: { deviceId: true, name: true },
    });
    if (!device) throw new MaintenanceError("Device not found");
    label = device.name;
    input = { scope: MaintenanceScope.DEVICES, devicePublicIds: [device.deviceId] };
  }
  return createWindow(
    actor,
    {
      ...input,
      name: `Maintenance: ${label}`.slice(0, MAINTENANCE_LIMITS.nameMax),
      description: `Started from the dashboard for ${hours} hour${hours === 1 ? "" : "s"}.`,
      kind: MaintenanceKind.ONE_OFF,
      startsAt: now,
      endsAt: new Date(now.getTime() + hours * 3_600_000),
      suppressAlerts: true,
    },
    now,
  );
}
