import "server-only";
import type { Prisma } from "@/generated/prisma/client";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { redis } from "@/server/infrastructure/events/bus";
import { logger } from "@/server/infrastructure/logger/logger";
import { ipPolicyControl, type DynsecResponse } from "@/server/infrastructure/mqtt/dynsec";
import {
  evaluateIpAccess,
  ipMatchesAny,
  parseCidrList,
  type ClientAddress,
  type IpDenyReason,
} from "@/lib/ip";
import { parseBrokerPolicies, sameCidrs } from "@/lib/broker-connection-event";

/**
 * Source-address restrictions on device credentials.
 *
 * Each device either inherits its team's `deviceAllowedCidrs` or carries its
 * own `allowedCidrs`; the effective list empty means "anywhere", which is
 * also what every existing device gets.
 *
 * Enforcement:
 *  - Broker: the zenstier-ip-policy Mosquitto plugin refuses the CONNECT of a
 *    restricted username from an unlisted address before dynsec checks the
 *    password, using the TCP peer address. It holds only usernames with a
 *    non-empty list. This module pushes changes as they are saved; the worker
 *    reconciles the whole set from the database on every (re)connect and
 *    every few minutes (syncBrokerPolicies), so a missed push or a broker
 *    that lost its state file converges.
 *  - HTTP: agent endpoints that identify a device (file transfers) check the
 *    same list against client-ip.ts, under the usual rule: an unverified
 *    address (no TRUSTED_PROXIES) never satisfies an allowlist.
 */

const log = logger.child({ module: "device-ip-policy" });

/** Per device and for the team default. The plugin accepts up to 200. */
export const MAX_DEVICE_IP_ENTRIES = 100;
/** setPolicy commands per control message; keeps payloads well under 256 KiB. */
const PUSH_BATCH = 50;
const STATUS_KEY = "zenstier:ip-policy:broker";

export class DeviceIpPolicyError extends Error {
  constructor(
    message: string,
    /** Set when ticking the confirmation would let the save through. */
    readonly needsConfirmation = false,
  ) {
    super(message);
    this.name = "DeviceIpPolicyError";
  }
}

/** The broker answered nothing: the plugin is not loaded. */
export class BrokerPolicyUnavailableError extends Error {
  constructor() {
    super(
      "The broker does not have the zenstier-ip-policy plugin loaded, so device address restrictions are not enforced there. See INSTALL.md.",
    );
    this.name = "BrokerPolicyUnavailableError";
  }
}

export function effectiveCidrs(
  device: { ipPolicyInherit: boolean; allowedCidrs: readonly string[] },
  team: { deviceAllowedCidrs: readonly string[] },
): string[] {
  return [...(device.ipPolicyInherit ? team.deviceAllowedCidrs : device.allowedCidrs)];
}

export function parseDeviceIpList(raw: string | readonly string[]): string[] {
  const { entries, errors } = parseCidrList(raw, MAX_DEVICE_IP_ENTRIES);
  if (errors.length) throw new DeviceIpPolicyError(`Allowed addresses: ${errors.slice(0, 3).join("; ")}`);
  return entries;
}

// ── Broker ─────────────────────────────────────────────────────────────────

export interface BrokerPolicyStatus {
  ok: boolean;
  /** Epoch ms of the last attempt. */
  at: number;
  error?: string;
  /** Policies the plugin holds after the last successful sync. */
  policies?: number;
  /** Degraded but working: unreadable state file at startup, wrong plugin order. */
  loadError?: string;
}

async function recordStatus(status: BrokerPolicyStatus): Promise<void> {
  try {
    await redis().set(STATUS_KEY, JSON.stringify(status), "EX", 24 * 60 * 60);
  } catch (err) {
    log.warn("could not record broker policy status", { error: String(err) });
  }
}

/** The last push or sync outcome, for the UI. Null if none recorded. */
export async function brokerPolicyStatus(): Promise<BrokerPolicyStatus | null> {
  try {
    const raw = await redis().get(STATUS_KEY);
    return raw ? (JSON.parse(raw) as BrokerPolicyStatus) : null;
  } catch {
    return null;
  }
}

async function control(commands: Record<string, unknown>[]): Promise<DynsecResponse[]> {
  const responses = await ipPolicyControl.send(commands.map((c) => ({ ...c, command: String(c.command) })));
  // The broker answers an unregistered $CONTROL topic with a bare error and
  // no `responses`, which the client turns into an empty list.
  if (responses.length === 0) throw new BrokerPolicyUnavailableError();
  const failed = responses.filter((r) => r.error);
  if (failed.length) {
    throw new Error(`broker refused: ${failed.map((f) => `${f.command}: ${f.error}`).join("; ")}`);
  }
  return responses;
}

/** Sets (or, with an empty list, clears) each username's policy at the broker. */
export async function pushBrokerPolicies(entries: { username: string; cidrs: readonly string[] }[]): Promise<{ kicked: number }> {
  let kicked = 0;
  for (let i = 0; i < entries.length; i += PUSH_BATCH) {
    const batch = entries.slice(i, i + PUSH_BATCH);
    const responses = await control(
      batch.map((e) => ({ command: "setPolicy", username: e.username, cidrs: [...e.cidrs] })),
    );
    for (const r of responses) {
      const n = (r.data as { kicked?: unknown } | undefined)?.kicked;
      if (typeof n === "number") kicked += n;
    }
  }
  return { kicked };
}

export async function brokerPluginStatus(): Promise<Record<string, unknown>> {
  const [r] = await control([{ command: "getStatus" }]);
  return (r?.data as Record<string, unknown>) ?? {};
}

export async function brokerLiveConnections(): Promise<unknown> {
  const [r] = await control([{ command: "listConnections" }]);
  return r?.data;
}

export interface PushOutcome {
  applied: boolean;
  error?: string;
  /** Live sessions the broker dropped because the new list excludes them. */
  kicked?: number;
}

/**
 * Pushes the current effective policy of these devices (internal ids). Never
 * throws: the database is the source of truth and the worker's next sync
 * retries, so the caller only reports the outcome.
 */
export async function applyDevicePolicies(devicePks: string[]): Promise<PushOutcome> {
  if (devicePks.length === 0) return { applied: true, kicked: 0 };
  const devices = await prisma.device.findMany({
    where: { id: { in: devicePks } },
    select: {
      deviceId: true,
      ipPolicyInherit: true,
      allowedCidrs: true,
      team: { select: { deviceAllowedCidrs: true } },
    },
  });
  try {
    const { kicked } = await pushBrokerPolicies(
      devices.map((d) => ({ username: d.deviceId, cidrs: effectiveCidrs(d, d.team) })),
    );
    return { applied: true, kicked };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    log.error("could not push device address policies to the broker", { count: devices.length, error });
    await recordStatus({ ok: false, at: Date.now(), error });
    return { applied: false, error };
  }
}

export interface SyncResult {
  set: number;
  cleared: number;
  kicked: number;
  policies: number;
}

/**
 * Makes the broker hold exactly the database's non-empty effective lists.
 * Run by the worker on every broker (re)connect and on a timer. Throws when
 * the broker cannot be reached or lacks the plugin (after recording it).
 */
export async function syncBrokerPolicies(): Promise<SyncResult> {
  try {
    const [listed] = await control([{ command: "listPolicies" }]);
    const current = parseBrokerPolicies(listed?.data);
    if (!current) throw new Error("unreadable listPolicies answer");

    const desired = new Map<string, string[]>();
    const restricted = await prisma.device.findMany({
      where: {
        OR: [
          { ipPolicyInherit: false, NOT: { allowedCidrs: { isEmpty: true } } },
          { ipPolicyInherit: true, team: { NOT: { deviceAllowedCidrs: { isEmpty: true } } } },
        ],
      },
      select: {
        deviceId: true,
        ipPolicyInherit: true,
        allowedCidrs: true,
        team: { select: { deviceAllowedCidrs: true } },
      },
    });
    for (const d of restricted) {
      const cidrs = effectiveCidrs(d, d.team);
      if (cidrs.length) desired.set(d.deviceId, cidrs);
    }

    const changes: { username: string; cidrs: string[] }[] = [];
    const held = new Map(current.map((p) => [p.username, p.cidrs]));
    for (const [username, cidrs] of desired) {
      const have = held.get(username);
      if (!have || !sameCidrs(have, cidrs)) changes.push({ username, cidrs });
    }
    let cleared = 0;
    for (const username of held.keys()) {
      if (!desired.has(username)) {
        changes.push({ username, cidrs: [] });
        cleared++;
      }
    }

    const { kicked } = changes.length ? await pushBrokerPolicies(changes) : { kicked: 0 };
    const status = await brokerPluginStatus().catch(() => ({}) as Record<string, unknown>);
    const problems = [
      typeof status.loadError === "string" ? `the plugin could not read its state file (${status.loadError})` : null,
      typeof status.orderViolations === "number" && status.orderViolations > 0
        ? "the plugin is loaded after dynamic security, so refused devices connect briefly before being dropped; fix the plugin order in mosquitto.conf"
        : null,
    ].filter((p): p is string => p !== null);
    await recordStatus({
      ok: true,
      at: Date.now(),
      policies: desired.size,
      ...(problems.length ? { loadError: problems.join("; ") } : {}),
    });
    if (changes.length) {
      log.info("broker address policies reconciled", { set: changes.length - cleared, cleared, kicked });
    }
    return { set: changes.length - cleared, cleared, kicked, policies: desired.size };
  } catch (err) {
    await recordStatus({ ok: false, at: Date.now(), error: err instanceof Error ? err.message : String(err) });
    throw err;
  }
}

// ── Saving ─────────────────────────────────────────────────────────────────

export interface DeviceIpPolicyView {
  inherit: boolean;
  allowlist: string[];
  teamDefault: string[];
  effective: string[];
}

export async function updateDeviceIpPolicy(
  actor: { userId: string; teamId: string },
  input: { deviceId: string; inherit: boolean; allowlist: string | string[]; confirmLockout: boolean },
  saver: ClientAddress,
): Promise<DeviceIpPolicyView & { broker: PushOutcome }> {
  const device = await prisma.device.findFirst({
    where: { teamId: actor.teamId, deviceId: input.deviceId },
    select: {
      id: true,
      deviceId: true,
      name: true,
      ipPolicyInherit: true,
      allowedCidrs: true,
      lastBrokerIp: true,
      team: { select: { deviceAllowedCidrs: true } },
    },
  });
  if (!device) throw new DeviceIpPolicyError("Device not found");

  // A device that inherits keeps its own list stored, so switching back to a
  // custom list does not lose it.
  const allowlist = input.inherit ? device.allowedCidrs : parseDeviceIpList(input.allowlist);
  const effective = input.inherit ? [...device.team.deviceAllowedCidrs] : allowlist;

  let confirmedLockout = false;
  if (effective.length > 0) {
    const excluded = device.lastBrokerIp ? !ipMatchesAny(device.lastBrokerIp, effective) : true;
    if (excluded) {
      if (!input.confirmLockout) {
        throw new DeviceIpPolicyError(
          device.lastBrokerIp
            ? `This would disconnect ${device.name}: it last connected from ${device.lastBrokerIp}, which the list does not include. Tick the confirmation to save anyway.`
            : `${device.name} has not connected since address tracking began, so it cannot be checked against the list. Tick the confirmation to save anyway.`,
          true,
        );
      }
      confirmedLockout = true;
    }
  }

  const previous = effectiveCidrs(device, device.team);
  const metadata: Prisma.InputJsonObject = {
    deviceId: device.deviceId,
    name: device.name,
    inherit: input.inherit,
    allowlist,
    effective,
    previousInherit: device.ipPolicyInherit,
    previousEffective: previous,
    ...(confirmedLockout ? { confirmedLockout: true, observedIp: device.lastBrokerIp } : {}),
  };
  await prisma.$transaction([
    prisma.device.update({
      where: { id: device.id },
      data: { ipPolicyInherit: input.inherit, allowedCidrs: allowlist },
    }),
    prisma.auditLog.create({
      data: {
        userId: actor.userId,
        teamId: actor.teamId,
        action: AuditAction.DEVICE_IP_POLICY_UPDATED,
        targetType: "device",
        targetId: device.id,
        metadata,
        ipAddress: saver.ip,
      },
    }),
  ]);
  log.info("device ip policy updated", {
    deviceId: device.deviceId,
    inherit: input.inherit,
    entries: effective.length,
  });

  const broker = await applyDevicePolicies([device.id]);
  return { inherit: input.inherit, allowlist, teamDefault: device.team.deviceAllowedCidrs, effective, broker };
}

export async function updateTeamDeviceIpPolicy(
  actor: { userId: string; teamId: string },
  input: { allowlist: string | string[]; confirmLockout: boolean },
  saver: ClientAddress,
): Promise<{ allowlist: string[]; devices: number; broker: PushOutcome }> {
  const allowlist = parseDeviceIpList(input.allowlist);
  const team = await prisma.team.findUniqueOrThrow({
    where: { id: actor.teamId },
    select: { deviceAllowedCidrs: true },
  });
  const inheriting = await prisma.device.findMany({
    where: { teamId: actor.teamId, ipPolicyInherit: true },
    select: { id: true, name: true, lastBrokerIp: true },
    orderBy: { name: "asc" },
  });

  // Devices never seen since tracking began are not counted: there is
  // nothing to check them against, and they would make every save noisy.
  const excluded =
    allowlist.length > 0
      ? inheriting.filter((d) => d.lastBrokerIp && !ipMatchesAny(d.lastBrokerIp, allowlist))
      : [];
  if (excluded.length > 0 && !input.confirmLockout) {
    const names = excluded
      .slice(0, 5)
      .map((d) => `${d.name} (${d.lastBrokerIp})`)
      .join(", ");
    const more = excluded.length > 5 ? ` and ${excluded.length - 5} more` : "";
    throw new DeviceIpPolicyError(
      `This would disconnect ${excluded.length} device${excluded.length === 1 ? "" : "s"} that last connected from outside the list: ${names}${more}. Tick the confirmation to save anyway.`,
      true,
    );
  }

  await prisma.$transaction([
    prisma.team.update({ where: { id: actor.teamId }, data: { deviceAllowedCidrs: allowlist } }),
    prisma.auditLog.create({
      data: {
        userId: actor.userId,
        teamId: actor.teamId,
        action: AuditAction.DEVICE_IP_POLICY_UPDATED,
        targetType: "team",
        targetId: actor.teamId,
        metadata: {
          teamDefault: true,
          allowlist,
          previousAllowlist: team.deviceAllowedCidrs,
          devices: inheriting.length,
          ...(excluded.length ? { confirmedLockout: true, excludedDevices: excluded.length } : {}),
        },
        ipAddress: saver.ip,
      },
    }),
  ]);
  const broker = await applyDevicePolicies(inheriting.map((d) => d.id));
  return { allowlist, devices: inheriting.length, broker };
}

// ── HTTP ───────────────────────────────────────────────────────────────────

export type DeviceAccessVerdict =
  | { allowed: true }
  | { allowed: false; reason: IpDenyReason; device: { id: string; deviceId: string; name: string; teamId: string } };

/**
 * Whether an agent HTTP request for this device (internal id) may proceed,
 * judged on the address from client-ip.ts. No list: allowed. A list and an
 * unverified address: refused, as for every other allowlist.
 */
export async function checkDeviceHttpAccess(devicePk: string, address: ClientAddress): Promise<DeviceAccessVerdict> {
  const device = await prisma.device.findUnique({
    where: { id: devicePk },
    select: {
      id: true,
      deviceId: true,
      name: true,
      teamId: true,
      ipPolicyInherit: true,
      allowedCidrs: true,
      team: { select: { deviceAllowedCidrs: true } },
    },
  });
  if (!device) return { allowed: true };
  const allowlist = effectiveCidrs(device, device.team);
  if (allowlist.length === 0) return { allowed: true };
  const verdict = evaluateIpAccess(address, { allowlist });
  if (verdict.allowed) return verdict;
  return {
    allowed: false,
    reason: verdict.reason,
    device: { id: device.id, deviceId: device.deviceId, name: device.name, teamId: device.teamId },
  };
}
