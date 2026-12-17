import "server-only";
import { v5 as uuidv5 } from "uuid";
import { randomUUID } from "node:crypto";
import { AuditAction, CommandStatus, DeviceStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { publishCommand } from "@/server/infrastructure/mqtt/publisher";
import { checkCommandRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { PROTOCOL_VERSION, topics } from "@/lib/protocol";
import type { DispatchCommandInput } from "./command.schema";
import {
  assertCommandAllowed,
  holdIfApprovalRequired,
} from "@/server/modules/approvals/approval.gate";

const log = logger.child({ module: "commands" });

/** Fixed namespace so command ids are reproducible across processes. */
const ZENSTIER_NAMESPACE = "8b1d6a6e-4a1f-4c7e-9d2b-6f0e5a3c1b74";

/**
 * Deterministic per-device command id.
 *
 * For a broadcast the payload carries only the batch id, and each agent derives
 * its own command id from (batchId, its own device id). The server pre-inserted
 * rows with exactly those ids, so no per-device lookup table has to travel on
 * the wire. Re-publishing a stuck command also yields the same id, folding a
 * duplicate execution into the same history row.
 */
export function commandIdFor(batchId: string, deviceId: string): string {
  return uuidv5(`${batchId}:${deviceId}`, ZENSTIER_NAMESPACE);
}

export interface DispatchOutcome {
  batchId: string;
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
  /**
   * Set when the team's approval policy held the command. Nothing was
   * published: `dispatched` is empty and `batchId` is "".
   */
  approval?: { requestId: string; expiresAt: string; reasons: string[] };
}

/** Where a dispatch came from, when it was not the dashboard. */
export interface DispatchOrigin {
  /** Set for REST API calls; the audit row names the token that was used. */
  apiTokenId?: string;
  /** Set when the command is a saved script; the audit row names it. */
  script?: DispatchScriptRef;
  /** The requester's justification, shown to approvers if the command is held. */
  reason?: string;
  /**
   * Server-internal: set only by the approval service when replaying an
   * approved request, so the replay does not hold itself again.
   */
  approved?: { requestId: string; approverId: string };
  /** Server-internal: set by the worker's scheduler, which bypasses approval. */
  scheduleId?: string;
  /**
   * Set by the patches module for the install commands it builds. Marks the
   * batch so the worker refreshes inventory when each command finishes.
   * "packages" upgrades named packages (vulnerability findings).
   */
  patch?: "security" | "all" | "packages";
  /**
   * Set by the firewall module for the change scripts it builds: a one-line
   * description of the change. Marks the batch so the worker refreshes
   * inventory when each command finishes.
   */
  firewall?: string;
  /**
   * Set by the host-access module for the SSH key and account scripts it
   * builds: a one-line description. Marks the batch like `firewall`.
   */
  hostAccess?: string;
  /**
   * Set when an operator ran a command the AI assistant proposed. The human
   * is still the requester; this only marks the provenance, and the team's
   * `approvalForAiProposals` setting can hold such commands for review.
   */
  ai?: DispatchAiRef;
}

/** The AI conversation and proposal a dispatch came from. */
export interface DispatchAiRef {
  sessionId: string;
  proposalId: string;
}

/** The script version a dispatch ran, as recorded in the audit metadata. */
export interface DispatchScriptRef {
  id: string;
  name: string;
  version: number;
  versionId: string;
  /** Validated values, exactly as exported to the script. */
  parameters: Record<string, string>;
}

export async function dispatchCommand(
  userId: string,
  teamId: string,
  input: DispatchCommandInput,
  origin: DispatchOrigin = {},
): Promise<DispatchOutcome> {
  // Role allowlists bind every caller: the console, API tokens (as their
  // creator), schedules, and approved requests (still the requester's command).
  await assertCommandAllowed(userId, teamId, input.command);

  // The group id travels to the broker as a topic, not through a team-scoped
  // query, so it must be checked here. Without this, a caller could pass
  // their own device ids (which pass the target check below) alongside
  // another team's group id, and the broadcast would run on that team's
  // devices.
  if (input.groupId) {
    const group = await prisma.deviceGroup.findFirst({
      where: { id: input.groupId, teamId },
      select: { id: true },
    });
    if (!group) throw new Error("Group not found in this team");
  }

  // A broadcast reaches every member of the group whatever device ids were
  // passed, so its targets must be exactly those members: a member left out
  // would run the command with no history row, and so no audit trail.
  const byGroup =
    input.groupId && (input.useBroadcastTopic || input.deviceIds.length === 0);

  // Targets are always resolved within the caller's team, so a device id from
  // another team simply does not match.
  const targets = await prisma.device.findMany({
    where: {
      teamId,
      ...(byGroup
        ? { groupId: input.groupId }
        : { deviceId: { in: input.deviceIds } }),
    },
    select: { id: true, deviceId: true, status: true, name: true },
  });

  if (targets.length === 0) {
    throw new Error("No matching devices in this team");
  }

  // Four-eyes gate, before the online and rate-limit checks: the request is
  // re-validated in full when it is approved. Approved replays and schedules
  // skip it (see the approvals module for why schedules may).
  if (!origin.approved && !origin.scheduleId) {
    const held = await holdIfApprovalRequired(
      userId,
      teamId,
      input,
      targets.map((t) => t.deviceId),
      origin,
    );
    if (held) return { batchId: "", dispatched: [], skipped: [], approval: held };
  }

  const skipped: { deviceId: string; reason: string }[] = [];
  const online = targets.filter((t) => {
    if (t.status !== DeviceStatus.ONLINE) {
      skipped.push({ deviceId: t.deviceId, reason: "offline" });
      return false;
    }
    return true;
  });

  if (online.length === 0) {
    throw new Error("All selected devices are offline");
  }

  // Rate limit before writing anything.
  const limit = await checkCommandRateLimit(
    userId,
    online.map((d) => d.deviceId),
  );
  if (limit.userRetryAfterMs > 0) {
    await prisma.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.COMMAND_RATE_LIMITED,
        targetType: "user",
        targetId: userId,
        metadata: { retryAfterMs: limit.userRetryAfterMs },
      },
    });
    throw new Error(
      `Rate limit reached. Try again in ${Math.ceil(limit.userRetryAfterMs / 1000)}s`,
    );
  }
  // A broadcast cannot skip one member: the single publish reaches all of
  // them, and a skipped member would execute with no history row.
  if (input.useBroadcastTopic && limit.limited.length > 0) {
    const wait = Math.max(...limit.limited.map((l) => l.retryAfterMs));
    throw new Error(
      `${limit.limited.length} device(s) in the group are rate limited. Try again in ${Math.ceil(wait / 1000)}s, or send per device`,
    );
  }
  for (const l of limit.limited) {
    skipped.push({
      deviceId: l.deviceId,
      reason: `rate limited (${Math.ceil(l.retryAfterMs / 1000)}s)`,
    });
  }

  const allowedSet = new Set(limit.allowed);
  const finalTargets = online.filter((d) => allowedSet.has(d.deviceId));
  if (finalTargets.length === 0) {
    throw new Error("All selected devices are rate limited");
  }

  const batchId = randomUUID();
  const issuedAt = new Date();
  const expiresAt = new Date(issuedAt.getTime() + input.timeoutMs + 30_000);

  // Rows must exist BEFORE publishing: a fast agent can return a result
  // before the insert lands, and the output FK would then fail silently.
  await prisma.$transaction([
    prisma.commandBatch.create({
      data: {
        id: batchId,
        userId,
        teamId,
        command: input.command,
        groupId: input.groupId ?? null,
        patchScope: origin.patch ?? null,
        firewallOp: origin.firewall ?? null,
        hostAccessOp: origin.hostAccess ?? null,
      },
    }),
    prisma.command.createMany({
      data: finalTargets.map((t) => ({
        id: commandIdFor(batchId, t.deviceId),
        correlationId: commandIdFor(batchId, t.deviceId),
        userId,
        teamId,
        deviceId: t.id,
        batchId,
        command: input.command,
        status: CommandStatus.PENDING,
        timeoutMs: input.timeoutMs,
      })),
    }),
    prisma.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.COMMAND_DISPATCHED,
        targetType: "batch",
        targetId: batchId,
        metadata: {
          command: input.command,
          deviceIds: finalTargets.map((t) => t.deviceId),
          ...(origin.apiTokenId ? { via: "api", apiTokenId: origin.apiTokenId } : {}),
          ...(origin.script ? { script: { ...origin.script } } : {}),
          ...(origin.approved
            ? {
                approvalRequestId: origin.approved.requestId,
                approvedBy: origin.approved.approverId,
              }
            : {}),
          ...(origin.patch ? { patch: origin.patch } : {}),
          ...(origin.firewall ? { firewall: origin.firewall } : {}),
          ...(origin.hostAccess ? { hostAccess: origin.hostAccess } : {}),
          ...(origin.ai ? { ai: { ...origin.ai } } : {}),
        },
      },
    }),
  ]);

  const dispatched: { deviceId: string; commandId: string }[] = [];

  if (input.useBroadcastTopic && input.groupId) {
    // One publish reaches the whole group; each agent derives its own id.
    await publishCommand(topics.broadcastCommand(input.groupId), {
      v: PROTOCOL_VERSION,
      batch_id: batchId,
      type: "exec",
      issued_at: issuedAt.toISOString(),
      expires_at: expiresAt.toISOString(),
      issued_by: userId,
      command: input.command,
      timeout_sec: Math.ceil(input.timeoutMs / 1000),
    });
    for (const t of finalTargets) {
      dispatched.push({
        deviceId: t.deviceId,
        commandId: commandIdFor(batchId, t.deviceId),
      });
    }
  } else {
    // Per-device fan-out: one publish each, giving per-device delivery control.
    await Promise.all(
      finalTargets.map(async (t) => {
        const commandId = commandIdFor(batchId, t.deviceId);
        await publishCommand(topics.command(t.deviceId), {
          v: PROTOCOL_VERSION,
          id: commandId,
          batch_id: batchId,
          type: "exec",
          issued_at: issuedAt.toISOString(),
          expires_at: expiresAt.toISOString(),
          issued_by: userId,
          command: input.command,
          timeout_sec: Math.ceil(input.timeoutMs / 1000),
          stream: true,
        });
        dispatched.push({ deviceId: t.deviceId, commandId });
      }),
    );
  }

  await prisma.command.updateMany({
    where: { batchId },
    data: { status: CommandStatus.DISPATCHED, dispatchedAt: new Date() },
  });

  log.info("command dispatched", {
    batchId,
    targets: dispatched.length,
    skipped: skipped.length,
  });

  return { batchId, dispatched, skipped };
}

export function listCommandHistory(
  teamId: string,
  deviceId?: string,
  limit = 50,
) {
  return prisma.command.findMany({
    where: {
      teamId,
      ...(deviceId ? { device: { deviceId } } : {}),
    },
    orderBy: { createdAt: "desc" },
    take: limit,
    include: { device: { select: { name: true, deviceId: true } } },
  });
}
