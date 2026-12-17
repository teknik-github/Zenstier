import "server-only";
import { Prisma } from "@/generated/prisma/client";
import { AlertMetric, AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { fireDeviceEventAlert } from "@/server/modules/alerts/alert.service";
import type { HostAccessFacts } from "@/lib/protocol";
import { diffHostAccess, MAX_EVENTS, userAlertWorthy, type HostAccessEvent } from "./diff";
import { hostAccessFrom } from "./host-access-facts";

const log = logger.child({ module: "host-access" });

const AUDIT: Record<HostAccessEvent["kind"], AuditAction> = {
  key_added: AuditAction.HOST_ACCESS_KEY_ADDED,
  key_removed: AuditAction.HOST_ACCESS_KEY_REMOVED,
  sudo_granted: AuditAction.HOST_ACCESS_SUDO_GRANTED,
  sudo_revoked: AuditAction.HOST_ACCESS_SUDO_REVOKED,
  user_added: AuditAction.HOST_ACCESS_USER_ADDED,
  user_removed: AuditAction.HOST_ACCESS_USER_REMOVED,
};

/** The sentence an alert carries; device-reported text is clipped. */
export function eventDetail(deviceName: string, e: HostAccessEvent): string {
  const clip = (s: string, n = 60) => (s.length > n ? `${s.slice(0, n)}…` : s);
  switch (e.kind) {
    case "key_added":
    case "key_removed":
      return `${deviceName}: ${e.keyType} key ${e.fingerprint}${e.comment ? ` (${clip(e.comment)})` : ""} ${e.kind === "key_added" ? "added for" : "removed from"} ${e.user}`;
    case "sudo_granted":
    case "sudo_revoked":
      return `${deviceName}: ${e.principal} ${e.kind === "sudo_granted" ? "gained" : "lost"} sudo${e.via ? ` via ${e.via}` : ""}${e.allCommands ? ", all commands" : ""}${e.nopasswd ? ", without a password" : ""}`;
    case "user_added":
    case "user_removed":
      return `${deviceName}: account ${e.user} (uid ${e.uid}${e.login ? `, ${e.shell || "/bin/sh"}` : ", no login shell"}) ${e.kind === "user_added" ? "created" : "deleted"}`;
  }
}

function alertFor(e: HostAccessEvent): { metric: AlertMetric; dedupeKey: string } | null {
  switch (e.kind) {
    case "key_added":
      return { metric: AlertMetric.SSH_KEY_ADDED, dedupeKey: `${e.user}:${e.fingerprint}` };
    case "sudo_granted":
      return { metric: AlertMetric.SUDO_GRANTED, dedupeKey: e.principal };
    case "user_added":
      return userAlertWorthy(e) ? { metric: AlertMetric.LOCAL_USER_ADDED, dedupeKey: e.user } : null;
    default:
      return null;
  }
}

/**
 * Stores a device's host access report and audits what changed since the
 * previous one, firing the SSH_KEY_ADDED / SUDO_GRANTED / LOCAL_USER_ADDED
 * event rules. Called by the facts module before it stores the rest of the
 * inventory. `report` undefined means the agent did not send the section
 * (too old, or it failed to parse): the stored snapshot is cleared, so the
 * next report that has it is a fresh baseline rather than a diff against
 * something stale.
 */
export async function recordHostAccess(
  device: { id: string; deviceId: string; teamId: string; name: string },
  report: HostAccessFacts | undefined,
  at = new Date(),
): Promise<HostAccessEvent[]> {
  const row = await prisma.deviceFacts.findUnique({
    where: { deviceId: device.id },
    select: { hostAccess: true },
  });
  if (!report) {
    if (row && row.hostAccess !== null) {
      await prisma.deviceFacts.update({ where: { deviceId: device.id }, data: { hostAccess: Prisma.DbNull } });
    }
    return [];
  }

  const events = diffHostAccess(hostAccessFrom(row?.hostAccess), report);
  const value = report as unknown as Prisma.InputJsonValue;
  await prisma.deviceFacts.upsert({
    where: { deviceId: device.id },
    create: { deviceId: device.id, hostAccess: value },
    update: { hostAccess: value },
  });
  if (events.length === 0) return events;

  log.info("host access changed", { deviceId: device.deviceId, changes: events.length });
  const recorded = events.slice(0, MAX_EVENTS);
  await prisma.auditLog.createMany({
    data: recorded.map((e, i) => ({
      teamId: device.teamId,
      userId: null,
      action: AUDIT[e.kind],
      targetType: "device",
      targetId: device.id,
      metadata: {
        deviceId: device.deviceId,
        name: device.name,
        ...e,
        detail: eventDetail(device.name, e),
        ...(i === recorded.length - 1 && events.length > recorded.length
          ? { more: events.length - recorded.length }
          : {}),
      },
    })),
  });

  for (const e of recorded) {
    const alert = alertFor(e);
    if (!alert) continue;
    await fireDeviceEventAlert({
      teamId: device.teamId,
      metric: alert.metric,
      device: { id: device.id, name: device.name },
      detail: eventDetail(device.name, e),
      dedupeKey: alert.dedupeKey,
      metadata: {
        kind: e.kind,
        ...("user" in e ? { user: e.user } : {}),
        ...("fingerprint" in e ? { fingerprint: e.fingerprint } : {}),
        ...("principal" in e ? { principal: e.principal } : {}),
      },
      at,
    }).catch((err) => log.error("host access alert failed", { error: String(err) }));
  }
  return events;
}
