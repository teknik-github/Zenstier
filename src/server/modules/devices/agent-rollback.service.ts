import "server-only";
import { Prisma } from "@/generated/prisma/client";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import type { UpdateRollback } from "@/lib/protocol";

const log = logger.child({ module: "agent-rollback" });

/**
 * Records an automatic rollback of a failed self-update, as reported by the
 * restored agent (agent/internal/update). Called by the worker only.
 *
 * The report rides a retained status message, so the same one arrives again
 * after a worker restart; the unique (device, rolledBackAt) key turns that
 * into a no-op, and the audit entry is written only for the first copy.
 *
 * A rollout that sent this update picks the row up on its next tick and
 * marks the device FAILED (rollout.driver.ts).
 */
export async function recordUpdateRollback(
  device: { id: string; deviceId: string; teamId: string; name: string },
  report: UpdateRollback,
): Promise<void> {
  const rolledBackAt = new Date(report.at);
  if (Number.isNaN(rolledBackAt.getTime())) {
    log.warn("rollback report with an unreadable time", { deviceId: device.deviceId, at: report.at });
    return;
  }
  const reason = report.reason.slice(0, 500) || "No reason given";

  try {
    await prisma.agentUpdateRollback.create({
      data: {
        deviceId: device.id,
        fromVersion: report.from_version,
        toVersion: report.to_version,
        code: report.code ?? null,
        reason,
        rolledBackAt,
      },
    });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") return;
    throw err;
  }

  await prisma.auditLog.create({
    data: {
      // The agent acted on its own; there is no member to attribute it to.
      userId: null,
      teamId: device.teamId,
      action: AuditAction.AGENT_UPDATE_ROLLED_BACK,
      targetType: "device",
      targetId: device.deviceId,
      metadata: {
        device: device.name,
        from: report.to_version,
        to: report.from_version,
        code: report.code ?? null,
        reason,
        at: rolledBackAt.toISOString(),
      },
    },
  });
  log.warn("agent update rolled back", {
    deviceId: device.deviceId,
    failed: report.to_version,
    restored: report.from_version,
    code: report.code,
    reason,
  });
}

/** The most recent rollbacks on one device, newest first. */
export function listDeviceRollbacks(teamId: string, deviceId: string, take = 5) {
  return prisma.agentUpdateRollback.findMany({
    where: { deviceId, device: { teamId } },
    orderBy: { rolledBackAt: "desc" },
    take,
    select: { id: true, fromVersion: true, toVersion: true, code: true, reason: true, rolledBackAt: true },
  });
}

/** The team's recent rollbacks, newest first, for the updates page. */
export function listTeamRollbacks(teamId: string, take = 20) {
  return prisma.agentUpdateRollback.findMany({
    where: { device: { teamId } },
    orderBy: { reportedAt: "desc" },
    take,
    select: {
      id: true,
      fromVersion: true,
      toVersion: true,
      code: true,
      reason: true,
      rolledBackAt: true,
      device: { select: { name: true, deviceId: true } },
    },
  });
}
