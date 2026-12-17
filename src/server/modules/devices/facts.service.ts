import "server-only";
import { randomUUID } from "node:crypto";
import { Prisma } from "@/generated/prisma/client";
import { DeviceStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { publishCommand } from "@/server/infrastructure/mqtt/publisher";
import { publish, deviceChannel } from "@/server/infrastructure/events/bus";
import { PROTOCOL_VERSION, topics, type Facts } from "@/lib/protocol";
import { evaluateDeviceOnFacts } from "@/server/modules/compliance/compliance.service";
import { recordIntegrity } from "@/server/modules/devices/integrity.service";
import { recordHostAccess } from "@/server/modules/host-access/host-access-record";

const log = logger.child({ module: "facts" });

/** Inventory older than this is refreshed when the device next heartbeats. */
export const FACTS_MAX_AGE_MS = 6 * 60 * 60_000;
/** Do not ask again sooner than this if the agent has not answered. */
const REQUEST_RETRY_MS = 10 * 60_000;

/**
 * Facts requests are not user commands and have no row in command_history:
 * a scheduled inventory refresh is not something anyone did. The prefix lets
 * the worker route the result here instead of looking for a command.
 */
export const FACTS_ID_PREFIX = "facts-";

export function isFactsRequestId(id: string): boolean {
  return id.startsWith(FACTS_ID_PREFIX);
}

/** Publishes collect_facts to one device and records that it was asked. */
export async function requestFacts(device: { id: string; deviceId: string }) {
  const issuedAt = new Date();
  await prisma.deviceFacts.upsert({
    where: { deviceId: device.id },
    create: { deviceId: device.id, requestedAt: issuedAt },
    update: { requestedAt: issuedAt },
  });
  await publishCommand(topics.command(device.deviceId), {
    v: PROTOCOL_VERSION,
    id: `${FACTS_ID_PREFIX}${randomUUID()}`,
    type: "collect_facts",
    issued_at: issuedAt.toISOString(),
    expires_at: new Date(issuedAt.getTime() + 5 * 60_000).toISOString(),
  });
}

/**
 * Called on every fresh heartbeat. Cheap when nothing is due: the caller
 * already loaded both timestamps alongside the device row.
 */
export async function requestFactsIfDue(device: {
  id: string;
  deviceId: string;
  facts: { collectedAt: Date | null; requestedAt: Date | null } | null;
}) {
  const now = Date.now();
  const collected = device.facts?.collectedAt?.getTime() ?? 0;
  const requested = device.facts?.requestedAt?.getTime() ?? 0;
  if (now - collected < FACTS_MAX_AGE_MS) return;
  if (now - requested < REQUEST_RETRY_MS) return;
  try {
    await requestFacts(device);
    log.info("inventory requested", { deviceId: device.deviceId });
  } catch (err) {
    log.warn("inventory request failed", {
      deviceId: device.deviceId,
      error: String(err),
    });
  }
}

/**
 * Stores a collection. `publicDeviceId` comes from the MQTT topic, which the
 * broker ACL ties to the publishing device's credentials, so a device can only
 * ever write its own inventory.
 */
export async function storeFacts(publicDeviceId: string, facts: Facts) {
  const device = await prisma.device.findUnique({
    where: { deviceId: publicDeviceId },
    select: { id: true, deviceId: true, teamId: true, name: true, arch: true, agentVersion: true },
  });
  if (!device) return;

  // Before compliance below, which reads the integrity state. The periodic
  // collection is what notices an edited unit or config before a restart.
  if (facts.integrity) {
    try {
      await recordIntegrity(device, facts.integrity, { skipCompliance: true });
    } catch (err) {
      log.error("could not record agent integrity", { deviceId: publicDeviceId, error: String(err) });
    }
  }

  // Accounts, sudo and SSH keys: diffed against the previous report (audit
  // and event alerts) and stored in their own column.
  try {
    await recordHostAccess(device, facts.host_access);
  } catch (err) {
    log.error("could not record host access", { deviceId: publicDeviceId, error: String(err) });
  }

  const pendingUpdates = facts.updates.length;
  const securityUpdates = facts.updates.filter((u) => u.security).length;
  // Absent means unknown (or an agent from before the field), never "no".
  const rebootRequired = facts.reboot_required ?? null;
  const collectedAt = new Date();
  const data = {
    packageManager: facts.package_manager ?? null,
    packagesTotal: facts.packages_total,
    pendingUpdates,
    securityUpdates,
    rebootRequired,
    packages: facts.packages,
    updates: facts.updates,
    services: facts.services,
    listeners: facts.listeners,
    // Absent from agents that predate them; stored as NULL, never as "off".
    firewall: facts.firewall ?? Prisma.DbNull,
    fail2ban: facts.fail2ban ?? Prisma.DbNull,
    errors: facts.errors && Object.keys(facts.errors).length ? facts.errors : undefined,
    truncated: facts.truncated ?? false,
    collectedAt,
  };

  await prisma.deviceFacts.upsert({
    where: { deviceId: device.id },
    create: { deviceId: device.id, ...data },
    // An earlier collection's errors must not outlive a clean one.
    update: { ...data, errors: data.errors ?? Prisma.DbNull },
  });

  // Before the event below, so a page that reloads on it sees the results.
  // Never throws: a compliance failure must not cost the stored inventory.
  await evaluateDeviceOnFacts(device.id, facts, collectedAt);

  await publish(deviceChannel(publicDeviceId), {
    type: "device.facts",
    deviceId: publicDeviceId,
    collectedAt: collectedAt.toISOString(),
    pendingUpdates,
    securityUpdates,
    rebootRequired,
  });
}

/**
 * Manual refresh from the dashboard. Targets are resolved inside the caller's
 * team, so a device id from another team is simply not found.
 */
export async function refreshFacts(teamId: string, publicDeviceId: string) {
  const device = await prisma.device.findFirst({
    where: { teamId, deviceId: publicDeviceId },
    select: { id: true, deviceId: true, status: true },
  });
  if (!device) throw new Error("Device not found");
  if (device.status !== DeviceStatus.ONLINE) {
    throw new Error("Device is offline");
  }
  await requestFacts(device);
}
