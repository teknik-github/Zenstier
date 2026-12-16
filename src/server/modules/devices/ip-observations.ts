import "server-only";
import { AlertMetric, AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { ipMatchesAny, normalizeIp, type IpDenyReason } from "@/lib/ip";
import {
  parseLiveConnections,
  type ConnectionEvent,
} from "@/lib/broker-connection-event";
import { fireDeviceEventAlert } from "@/server/modules/alerts/alert.service";
import {
  applyDevicePolicies,
  brokerLiveConnections,
  effectiveCidrs,
} from "./ip-policy";

/**
 * Where devices connect from, as the broker saw it.
 *
 * Fed by the zenstier-ip-policy plugin's connection events (worker only) and
 * by refusals on agent HTTP endpoints. Never by anything the agent reports
 * about itself.
 *
 * Per device: `lastBrokerIp`/`lastBrokerIpAt` on the device row, plus at most
 * HISTORY_LIMIT DeviceIpObservation rows (accepted connections and refusals
 * per address). "New address" means no earlier ACCEPTED connection from it;
 * refusals never count as having been seen, so an attacker cannot pre-seed an
 * address, and the device's very first address is a baseline, not an alert.
 */

const log = logger.child({ module: "device-ip" });

export const HISTORY_LIMIT = 20;
/** Audit rows for refusals, per device, address and channel. */
const BLOCK_AUDIT_WINDOW_MS = 10 * 60_000;

type DeviceRow = {
  id: string;
  deviceId: string;
  name: string;
  teamId: string;
  lastBrokerIp: string | null;
  lastBrokerIpAt: Date | null;
  ipPolicyInherit: boolean;
  allowedCidrs: string[];
  team: { deviceAllowedCidrs: string[] };
};

const deviceSelect = {
  id: true,
  deviceId: true,
  name: true,
  teamId: true,
  lastBrokerIp: true,
  lastBrokerIpAt: true,
  ipPolicyInherit: true,
  allowedCidrs: true,
  team: { select: { deviceAllowedCidrs: true } },
} as const;

/** A device's MQTT username is its public device id. */
async function deviceByUsername(username: string): Promise<DeviceRow | null> {
  return prisma.device.findUnique({ where: { deviceId: username }, select: deviceSelect });
}

/** Keeps the most recently active HISTORY_LIMIT addresses. */
async function pruneHistory(devicePk: string): Promise<void> {
  const rows = await prisma.deviceIpObservation.findMany({
    where: { deviceId: devicePk },
    select: { id: true, lastConnectedAt: true, lastBlockedAt: true, firstSeenAt: true },
  });
  if (rows.length <= HISTORY_LIMIT) return;
  const latest = (r: (typeof rows)[number]) =>
    Math.max(r.lastConnectedAt?.getTime() ?? 0, r.lastBlockedAt?.getTime() ?? 0, r.firstSeenAt.getTime());
  rows.sort((a, b) => latest(b) - latest(a));
  await prisma.deviceIpObservation.deleteMany({
    where: { id: { in: rows.slice(HISTORY_LIMIT).map((r) => r.id) } },
  });
}

/**
 * Records an accepted broker connection. Returns true when the address is
 * new for a device that had connected from somewhere else before.
 */
export async function recordDeviceConnect(device: DeviceRow, ip: string, at: Date): Promise<boolean> {
  const known = await prisma.deviceIpObservation.findMany({
    where: { deviceId: device.id, lastConnectedAt: { not: null } },
    select: { ip: true },
  });
  const isNew = !known.some((k) => k.ip === ip) && known.length > 0;

  await prisma.deviceIpObservation.upsert({
    where: { deviceId_ip: { deviceId: device.id, ip } },
    create: { deviceId: device.id, ip, firstSeenAt: at, lastConnectedAt: at, connectCount: 1 },
    update: { lastConnectedAt: at, connectCount: { increment: 1 } },
  });
  // Conditional, so an event processed late never rolls the address back.
  await prisma.device.updateMany({
    where: { id: device.id, OR: [{ lastBrokerIpAt: null }, { lastBrokerIpAt: { lte: at } }] },
    data: { lastBrokerIp: ip, lastBrokerIpAt: at },
  });
  await pruneHistory(device.id);

  if (isNew) {
    const previous = device.lastBrokerIp;
    log.warn("device connected from a new address", { deviceId: device.deviceId, ip, previous });
    await prisma.auditLog.create({
      data: {
        teamId: device.teamId,
        userId: null,
        action: AuditAction.DEVICE_IP_CHANGED,
        targetType: "device",
        targetId: device.id,
        metadata: { deviceId: device.deviceId, name: device.name, ip, previousIp: previous },
        ipAddress: ip,
      },
    });
    await fireDeviceEventAlert({
      teamId: device.teamId,
      metric: AlertMetric.NEW_DEVICE_IP,
      device: { id: device.id, name: device.name },
      detail: `${device.name} connected from a new address, ${ip}${previous ? ` (previously ${previous})` : ""}`,
      dedupeKey: ip,
      metadata: { ip, previousIp: previous },
      at,
    }).catch((err) => log.error("new-address alert failed", { error: String(err) }));
  }

  // The broker should never have admitted this. It means the plugin's set
  // drifted from the database (or the plugin is missing): push this device's
  // policy now, which also drops the session.
  const allowlist = effectiveCidrs(device, device.team);
  if (allowlist.length > 0 && !ipMatchesAny(ip, allowlist)) {
    log.error("broker admitted a device from outside its allowlist; re-pushing its policy", {
      deviceId: device.deviceId,
      ip,
    });
    await applyDevicePolicies([device.id]);
  }
  return isNew;
}

export type BlockChannel = "broker" | "http";

/**
 * Records a refused connection or request: history, an audit row (at most
 * one per device, address and channel per 10 minutes) and the
 * DEVICE_IP_BLOCKED alert. `kicked` is a live session dropped by a policy
 * change rather than a refused attempt.
 */
export async function recordDeviceBlocked(input: {
  device: { id: string; deviceId: string; name: string; teamId: string };
  ip: string | null;
  channel: BlockChannel;
  reason: IpDenyReason | "policy_changed";
  kicked?: boolean;
  /** Broker refusals happen before the password is checked. */
  credentialVerified: boolean;
  at?: Date;
}): Promise<void> {
  const at = input.at ?? new Date();
  const ip = input.ip ?? "unknown";
  log.warn("device connection refused by address policy", {
    deviceId: input.device.deviceId,
    ip,
    channel: input.channel,
    reason: input.reason,
  });

  if (input.ip && !input.kicked) {
    await prisma.deviceIpObservation.upsert({
      where: { deviceId_ip: { deviceId: input.device.id, ip: input.ip } },
      create: { deviceId: input.device.id, ip: input.ip, firstSeenAt: at, lastBlockedAt: at, blockedCount: 1 },
      update: { lastBlockedAt: at, blockedCount: { increment: 1 } },
    });
    await pruneHistory(input.device.id);
  }

  // Fails closed (a wait) when Redis is down: skipping a duplicate audit row
  // beats flooding the table from a retry loop.
  const key = `audit:devblock:${input.device.id}:${ip}:${input.channel}:${input.kicked ? "kick" : "refuse"}`;
  if ((await consumeRateLimit(key, 1, BLOCK_AUDIT_WINDOW_MS)) === 0) {
    await prisma.auditLog.create({
      data: {
        teamId: input.device.teamId,
        userId: null,
        action: AuditAction.DEVICE_CONNECTION_BLOCKED,
        targetType: "device",
        targetId: input.device.id,
        metadata: {
          deviceId: input.device.deviceId,
          name: input.device.name,
          ip,
          channel: input.channel,
          reason: input.reason,
          kicked: input.kicked === true,
          credentialVerified: input.credentialVerified,
        },
        ipAddress: input.ip,
      },
    });
  }

  const what = input.kicked
    ? `${input.device.name} was disconnected: its address ${ip} is no longer allowed`
    : input.channel === "http"
      ? `${input.device.name}: agent HTTP request from ${ip} refused (${input.reason === "unverified" ? "address cannot be verified" : "address not allowed"})`
      : `${input.device.name}: broker connection from ${ip} refused, address not allowed`;
  await fireDeviceEventAlert({
    teamId: input.device.teamId,
    metric: AlertMetric.DEVICE_IP_BLOCKED,
    device: { id: input.device.id, name: input.device.name },
    detail: what,
    dedupeKey: `${input.channel}:${ip}`,
    metadata: { ip, channel: input.channel, reason: input.reason },
    at,
  }).catch((err) => log.error("blocked-address alert failed", { error: String(err) }));
}

/** Worker entry point for one plugin event. */
export async function handleConnectionEvent(event: ConnectionEvent): Promise<void> {
  const device = await deviceByUsername(event.username);
  if (!device) return; // backend identities, verify-script clients, deleted devices
  const ip = event.address ? normalizeIp(event.address) : null;

  if (event.kind === "connect") {
    if (!ip) {
      log.warn("connection event without a usable address", { deviceId: device.deviceId, address: event.address });
      return;
    }
    await recordDeviceConnect(device, ip, event.at);
    return;
  }
  // "plugin_order": admitted by a plugin loaded before zenstier-ip-policy,
  // then dropped by it, so the session existed and the password was right.
  const dropped = event.kind === "kicked" || event.reason === "plugin_order";
  if (event.reason === "plugin_order") {
    log.error("broker plugins are in the wrong order: zenstier-ip-policy must load before dynamic security", {
      deviceId: device.deviceId,
    });
  }
  await recordDeviceBlocked({
    device,
    ip,
    channel: "broker",
    reason: event.kind === "kicked" ? "policy_changed" : "not_listed",
    kicked: dropped,
    credentialVerified: dropped,
    at: event.at,
  });
}

/**
 * After the worker (re)connects: records the address of every device
 * already connected, in case its connect event was published while the
 * worker was away. Addresses equal to the stored one are skipped so a
 * restart does not inflate counts.
 */
export async function backfillLiveConnections(): Promise<number> {
  const live = parseLiveConnections(await brokerLiveConnections());
  let recorded = 0;
  for (const conn of live) {
    const ip = conn.address ? normalizeIp(conn.address) : null;
    if (!ip) continue;
    const device = await deviceByUsername(conn.username);
    if (!device || device.lastBrokerIp === ip) continue;
    await recordDeviceConnect(device, ip, new Date());
    recorded++;
  }
  return recorded;
}

export async function listDeviceIpHistory(devicePk: string) {
  return prisma.deviceIpObservation.findMany({
    where: { deviceId: devicePk },
    orderBy: [{ lastConnectedAt: { sort: "desc", nulls: "last" } }, { lastBlockedAt: "desc" }],
    take: HISTORY_LIMIT,
  });
}
