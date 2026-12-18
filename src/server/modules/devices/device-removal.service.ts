import "server-only";
import { AuditAction, TokenStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { revokeToken } from "@/server/modules/tokens/token.service";
import { deleteBrokerCredential } from "./broker-orphans";

const log = logger.child({ module: "device-removal" });

export class DeviceRemovalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DeviceRemovalError";
  }
}

export const BROKER_REVOKE_FAILED =
  "The broker could not revoke the device's credential. Check that the broker is reachable and try again.";

/**
 * Deletes a device, but only once its broker credential is gone. Deleting the
 * row first (or despite a failed revoke) would leave a credential that still
 * connects for a device nobody can see or revoke any more. When the broker
 * refuses, nothing is deleted and the caller gets a DeviceRemovalError. The
 * worker's orphan sweep (broker-orphans.ts) is the backstop for credentials
 * that slip through anyway.
 */
export async function deleteDevice(
  actorId: string,
  teamId: string,
  publicDeviceId: string,
  deps: { deleteCredential?: (username: string) => Promise<void> } = {},
): Promise<void> {
  const deleteCredential = deps.deleteCredential ?? deleteBrokerCredential;
  const device = await prisma.device.findFirst({
    where: { teamId, deviceId: publicDeviceId },
    include: { tokens: true },
  });
  if (!device) throw new DeviceRemovalError("Device not found");

  try {
    // The credential is named after the device; every token's name too, which
    // also covers a revoked token whose broker call was lost, and a device
    // with no token row at all. Broker first, so a failure leaves the
    // database (and the device's visibility) untouched.
    const usernames = new Set([device.deviceId, ...device.tokens.map((t) => t.mqttUsername)]);
    for (const username of usernames) await deleteCredential(username);
    for (const token of device.tokens) {
      if (token.status === TokenStatus.REVOKED) continue;
      await revokeToken(actorId, teamId, token.id);
    }
  } catch (err) {
    log.error("delete refused: broker credential not revoked", { deviceId: publicDeviceId, error: String(err) });
    throw new DeviceRemovalError(`${BROKER_REVOKE_FAILED} The device was not deleted.`);
  }

  await prisma.$transaction([
    prisma.device.delete({ where: { id: device.id } }),
    prisma.auditLog.create({
      data: {
        userId: actorId,
        teamId,
        action: AuditAction.DEVICE_DELETED,
        targetType: "device",
        targetId: device.id,
        metadata: { deviceId: device.deviceId, name: device.name },
      },
    }),
  ]);
  log.info("device deleted", { deviceId: publicDeviceId });
}
