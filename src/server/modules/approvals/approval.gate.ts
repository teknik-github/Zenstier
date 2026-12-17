import "server-only";
import type { Prisma } from "@/generated/prisma/client";
import { AuditAction, ApprovalKind, ApprovalStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { publish, teamChannel } from "@/server/infrastructure/events/bus";
import type { DispatchCommandInput } from "@/server/modules/commands/command.schema";
import {
  evaluateActionPolicy,
  evaluatePolicy,
  isActionAllowedForRole,
  isAllowedByAllowlist,
  type ApprovalPolicy,
  type GatedAction,
} from "./policy";
// Type-only: erased at runtime, so it does not reintroduce the import cycle.
import type { DispatchOrigin } from "@/server/modules/commands/command.service";

/**
 * The checks `dispatchCommand`, and the terminal, transfer and agent update
 * services, run before anything is published.
 *
 * Kept apart from approval.service.ts, which calls those services on
 * approval, so they can import this without an import cycle.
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

const ACTION_VERBS: Record<GatedAction, string> = {
  TERMINAL: "open terminals",
  FILE_PUSH: "send files to devices",
  FILE_PULL: "fetch files from devices",
  AGENT_UPDATE: "update agents",
};

/**
 * Enforces the role restriction for actions outside `dispatchCommand`: a role
 * with a command allowlist cannot open a shell or move files, which would
 * escape the allowlist. Read fresh, like `assertCommandAllowed`.
 */
export async function assertActionAllowed(
  userId: string,
  teamId: string,
  action: GatedAction,
): Promise<void> {
  const membership = await prisma.teamMember.findFirst({
    where: { teamId, userId },
    select: { role: { select: { name: true, commandAllowlist: true } } },
  });
  if (!membership) {
    throw new CommandNotAllowedError("Not a member of this team");
  }
  if (!isActionAllowedForRole(action, membership.role.commandAllowlist)) {
    throw new CommandNotAllowedError(
      `The ${membership.role.name} role has a command allowlist, so it cannot ${ACTION_VERBS[action]}`,
    );
  }
}

/** The team's approval policy, as stored. */
export async function loadApprovalPolicy(teamId: string): Promise<ApprovalPolicy> {
  const team = await prisma.team.findUnique({
    where: { id: teamId },
    select: {
      approvalMode: true,
      approvalPatterns: true,
      approvalDeviceThreshold: true,
      approvalTtlMinutes: true,
      approvalForTerminal: true,
      approvalForFilePush: true,
      approvalForAiProposals: true,
    },
  });
  if (!team) throw new Error("Team not found");
  return {
    mode: team.approvalMode,
    patterns: team.approvalPatterns,
    deviceThreshold: team.approvalDeviceThreshold,
    ttlMinutes: team.approvalTtlMinutes,
    requireForTerminal: team.approvalForTerminal,
    requireForFilePush: team.approvalForFilePush,
    requireForAiProposals: team.approvalForAiProposals,
  };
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
  origin: Pick<DispatchOrigin, "apiTokenId" | "reason" | "script" | "patch" | "firewall" | "hostAccess" | "ai">,
): Promise<HeldForApproval | null> {
  const policy = await loadApprovalPolicy(teamId);
  const decision = evaluatePolicy(policy, input.command, targetDeviceIds.length, {
    aiProposal: Boolean(origin.ai),
  });
  if (!decision.required) return null;

  const reason = origin.reason?.trim().slice(0, 500) || null;
  return recordRequest(userId, teamId, policy.ttlMinutes, {
    data: {
      kind: ApprovalKind.COMMAND,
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
        origin.script || origin.patch || origin.firewall || origin.hostAccess || origin.ai
          ? {
              ...(origin.script ? { script: { ...origin.script } } : {}),
              ...(origin.patch ? { patch: origin.patch } : {}),
              ...(origin.firewall ? { firewall: origin.firewall } : {}),
              ...(origin.hostAccess ? { hostAccess: origin.hostAccess } : {}),
              ...(origin.ai ? { ai: { ...origin.ai } } : {}),
            }
          : undefined,
    },
    audit: {
      command: input.command,
      deviceIds: targetDeviceIds,
      reasons: decision.reasons,
      ...(reason ? { reason } : {}),
      ...(origin.apiTokenId ? { via: "api", apiTokenId: origin.apiTokenId } : {}),
      ...(origin.firewall ? { firewall: origin.firewall } : {}),
      ...(origin.hostAccess ? { hostAccess: origin.hostAccess } : {}),
      ...(origin.ai ? { ai: { ...origin.ai } } : {}),
    },
  });
}

/**
 * Holds a terminal, file transfer or agent update when the policy says so.
 * Returns null when it may go ahead. `payload` is the kind-specific data the
 * approval replays (see request-payload.ts); `summary` is what the approver
 * and the audit log read.
 *
 * A second identical terminal or agent update request on the same device
 * returns the one already waiting instead of piling up duplicates.
 */
export async function holdActionIfRequired(
  userId: string,
  teamId: string,
  action: GatedAction,
  request: {
    deviceId: string;
    summary: string;
    payload: Prisma.InputJsonObject;
    reason?: string | null;
  },
): Promise<HeldForApproval | null> {
  const policy = await loadApprovalPolicy(teamId);
  const decision = evaluateActionPolicy(policy, action);
  if (!decision.required) return null;

  if (action === "TERMINAL" || action === "AGENT_UPDATE") {
    const waiting = await prisma.commandApprovalRequest.findFirst({
      where: {
        teamId,
        requesterId: userId,
        kind: action,
        status: ApprovalStatus.PENDING,
        expiresAt: { gt: new Date() },
        targetDeviceIds: { has: request.deviceId },
      },
      select: { id: true, expiresAt: true, reasons: true },
    });
    if (waiting) {
      return {
        requestId: waiting.id,
        expiresAt: waiting.expiresAt.toISOString(),
        reasons: waiting.reasons,
      };
    }
  }

  const reason = request.reason?.trim().slice(0, 500) || null;
  return recordRequest(userId, teamId, policy.ttlMinutes, {
    data: {
      kind: action,
      command: request.summary,
      deviceIds: [request.deviceId],
      targetDeviceIds: [request.deviceId],
      timeoutMs: 0,
      reasons: decision.reasons,
      reason,
      payload: request.payload,
    },
    audit: {
      kind: action,
      command: request.summary,
      deviceIds: [request.deviceId],
      reasons: decision.reasons,
      ...(reason ? { reason } : {}),
    },
  });
}

/** Throws when the requester already has too many requests waiting. */
export async function assertPendingCapacity(userId: string, teamId: string): Promise<void> {
  const waiting = await prisma.commandApprovalRequest.count({
    where: {
      teamId,
      requesterId: userId,
      status: ApprovalStatus.PENDING,
      expiresAt: { gt: new Date() },
    },
  });
  if (waiting >= MAX_PENDING_PER_REQUESTER) {
    throw new CommandNotAllowedError(
      `You already have ${waiting} requests waiting for approval. Cancel some, or wait for a decision`,
    );
  }
}

/**
 * Writes a PENDING request and its audit entry, and tells open dashboards.
 * Shared by every kind, so the cap, expiry and events cannot drift apart.
 */
export async function recordRequest(
  userId: string,
  teamId: string,
  ttlMinutes: number,
  request: {
    data: Omit<
      Prisma.CommandApprovalRequestUncheckedCreateInput,
      "teamId" | "requesterId" | "status" | "expiresAt"
    >;
    audit: Prisma.InputJsonObject;
  },
): Promise<HeldForApproval> {
  await assertPendingCapacity(userId, teamId);

  const expiresAt = new Date(Date.now() + ttlMinutes * 60_000);
  const reasons = Array.isArray(request.data.reasons) ? request.data.reasons : [];

  const created = await prisma.$transaction(async (tx) => {
    const row = await tx.commandApprovalRequest.create({
      data: {
        ...request.data,
        teamId,
        requesterId: userId,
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
        targetId: row.id,
        metadata: request.audit,
      },
    });
    return row;
  });

  await publishApprovalEvent(teamId, created.id, "PENDING");
  log.info("held for approval", {
    requestId: created.id,
    kind: request.data.kind ?? ApprovalKind.COMMAND,
    reasons,
  });

  return { requestId: created.id, expiresAt: expiresAt.toISOString(), reasons };
}

/**
 * Spends an approved terminal grant for this user and device, if one is
 * live. The conditional update is the lock: of two concurrent opens, exactly
 * one gets the grant. Returns the request id, or null when there is none.
 */
export async function consumeTerminalGrant(
  userId: string,
  teamId: string,
  publicDeviceId: string,
): Promise<string | null> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const now = new Date();
    const grant = await prisma.commandApprovalRequest.findFirst({
      where: {
        teamId,
        requesterId: userId,
        kind: ApprovalKind.TERMINAL,
        status: ApprovalStatus.APPROVED,
        targetDeviceIds: { has: publicDeviceId },
        grantUsedAt: null,
        grantExpiresAt: { gt: now },
      },
      orderBy: { grantExpiresAt: "asc" },
      select: { id: true },
    });
    if (!grant) return null;
    const { count } = await prisma.commandApprovalRequest.updateMany({
      where: { id: grant.id, grantUsedAt: null, grantExpiresAt: { gt: now } },
      data: { grantUsedAt: now },
    });
    if (count === 1) return grant.id;
  }
  return null;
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
