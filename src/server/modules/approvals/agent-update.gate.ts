import "server-only";
import { prisma } from "@/server/infrastructure/db/prisma";
import { holdActionIfRequired, type HeldForApproval } from "./approval.gate";

/**
 * The approval gate for `requestAgentUpdate`, kept out of that service so the
 * gate stays one call at the top of the user-facing entry point.
 *
 * Returns null when the update may go ahead, or when there is nothing to hold
 * (unknown device, no newer release): the service then refuses as usual.
 * Restricted roles may update agents, since only a signed release installs.
 */
export async function holdAgentUpdateIfRequired(
  actor: { userId: string; teamId: string },
  publicDeviceId: string,
): Promise<HeldForApproval | null> {
  const device = await prisma.device.findFirst({
    where: { teamId: actor.teamId, deviceId: publicDeviceId },
    select: { deviceId: true, name: true, arch: true, agentVersion: true },
  });
  if (!device) return null;
  // Loaded lazily: the agent update service imports this module.
  const { availableUpdate } = await import("@/server/modules/devices/agent-update.service");
  const release = await availableUpdate(device);
  if (!release) return null;

  return holdActionIfRequired(actor.userId, actor.teamId, "AGENT_UPDATE", {
    deviceId: device.deviceId,
    summary: `[agent update] ${device.agentVersion ?? "?"} → ${release.version} on ${device.name}`,
    payload: {
      deviceId: device.deviceId,
      deviceName: device.name,
      from: device.agentVersion,
      to: release.version,
      arch: release.arch,
      sha256: release.sha256,
    },
  });
}
