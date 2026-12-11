import "server-only";
import { AuditAction, ApprovalStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { publish, teamChannel } from "@/server/infrastructure/events/bus";
import type { DispatchCommandInput } from "@/server/modules/commands/command.schema";
import { evaluatePolicy, isAllowedByAllowlist } from "./policy";
// Type-only: erased at runtime, so it does not reintroduce the import cycle.
import type { DispatchOrigin } from "@/server/modules/commands/command.service";

/**
 * The two checks `dispatchCommand` runs before anything is published.
 *
 * Kept apart from approval.service.ts, which calls `dispatchCommand` on
 * approval, so the command service can import this without an import cycle.
 */

const log = logger.child({ module: "approvals" });

/** Held requests do not count against the command rate limit, so cap them. */
const MAX_PENDING_PER_REQUESTER = 20;

export class CommandNotAllowedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CommandNotAllowedError";
  }
}

/**
 * Enforces the requester's role allowlist.
 *
 * Read fresh on every dispatch, so editing a role or changing a member's role
 * takes effect immediately, including for API tokens (which act as their
 * creator) and for approved requests (still the requester's command).
 */
export async function assertCommandAllowed(
  userId: string,
  teamId: string,
  command: string,
): Promise<void> {
  const membership = await prisma.teamMember.findFirst({
    where: { teamId, userId },
    select: { role: { select: { name: true, commandAllowlist: true } } },
  });
  if (!membership) {
    throw new CommandNotAllowedError("Not a member of this team");
  }
  if (!isAllowedByAllowlist(command, membership.role.commandAllowlist)) {
    throw new CommandNotAllowedError(
      `The ${membership.role.name} role is not allowed to run this command`,
    );
  }
}

export interface HeldForApproval {
  requestId: string;
  expiresAt: string;
  reasons: string[];
}

/**
 * Records an approval request instead of dispatching, when the team's policy
 * says so. Returns null when the command may go straight out.
 */
export async function holdIfApprovalRequired(
  userId: string,
  teamId: string,
  input: DispatchCommandInput,
  targetDeviceIds: string[],
  origin: Pick<DispatchOrigin, "apiTokenId" | "reason" | "script" | "patch">,
): Promise<HeldForApproval | null> {
  const team = await prisma.team.findUnique({
    where: { id: teamId },
    select: {
      approvalMode: true,
      approvalPatterns: true,
      approvalDeviceThreshold: true,
      approvalTtlMinutes: true,
    },
  });
  if (!team) throw new Error("Team not found");

  const decision = evaluatePolicy(
    {
      mode: team.approvalMode,
      patterns: team.approvalPatterns,
      deviceThreshold: team.approvalDeviceThreshold,
      ttlMinutes: team.approvalTtlMinutes,
    },
    input.command,
    targetDeviceIds.length,
  );
  if (!decision.required) return null;

  const waiting = await prisma.commandApprovalRequest.count({
    where: {
      teamId,
      requesterId: userId,
      status: ApprovalStatus.PENDING,
      expiresAt: { gt: new Date() },
    },
  });
  if (waiting >= MAX_PENDING_PER_REQUESTER) {
    throw new Error(
      `You already have ${waiting} commands waiting for approval. Cancel some, or wait for a decision`,
    );
  }

  const expiresAt = new Date(Date.now() + team.approvalTtlMinutes * 60_000);
  const reason = origin.reason?.trim().slice(0, 500) || null;

  const request = await prisma.$transaction(async (tx) => {
    const created = await tx.commandApprovalRequest.create({
      data: {
        teamId,
        requesterId: userId,
        command: input.command,
        deviceIds: input.deviceIds,
        groupId: input.groupId ?? null,
        useBroadcastTopic: input.useBroadcastTopic,
        timeoutMs: input.timeoutMs,
        targetDeviceIds,
        reasons: decision.reasons,
        reason,
        apiTokenId: origin.apiTokenId ?? null,
        dispatchOrigin:
          origin.script || origin.patch
            ? {
                ...(origin.script ? { script: { ...origin.script } } : {}),
                ...(origin.patch ? { patch: origin.patch } : {}),
              }
            : undefined,
        status: ApprovalStatus.PENDING,
        expiresAt,
      },
      select: { id: true },
    });
    await tx.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.COMMAND_APPROVAL_REQUESTED,
        targetType: "approval",
        targetId: created.id,
        metadata: {
          command: input.command,
          deviceIds: targetDeviceIds,
          reasons: decision.reasons,
          ...(reason ? { reason } : {}),
          ...(origin.apiTokenId ? { via: "api", apiTokenId: origin.apiTokenId } : {}),
        },
      },
    });
    return created;
  });

  await publishApprovalEvent(teamId, request.id, "PENDING");
  log.info("command held for approval", {
    requestId: request.id,
    targets: targetDeviceIds.length,
    reasons: decision.reasons,
  });

  return {
    requestId: request.id,
    expiresAt: expiresAt.toISOString(),
    reasons: decision.reasons,
  };
}

export async function publishApprovalEvent(
  teamId: string,
  requestId: string,
  status: ApprovalStatus,
  extra: {
    batchId?: string | null;
    dispatched?: { deviceId: string; commandId: string }[];
    error?: string | null;
  } = {},
): Promise<void> {
  // Live updates are a convenience; the request row is the record.
  await publish(teamChannel(teamId), {
    type: "approval.updated",
    requestId,
    status,
    batchId: extra.batchId ?? null,
    dispatched: extra.dispatched ?? [],
    error: extra.error ?? null,
  }).catch((err) =>
    log.warn("approval event not published", { requestId, error: String(err) }),
  );
}
