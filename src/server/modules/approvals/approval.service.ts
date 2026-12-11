import "server-only";
import {
  ApprovalMode,
  ApprovalStatus,
  AuditAction,
} from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  dispatchCommand,
  type DispatchOrigin,
  type DispatchOutcome,
} from "@/server/modules/commands/command.service";
import { assertCommandAllowed, publishApprovalEvent } from "./approval.gate";
import {
  evaluatePolicy,
  validatePatternList,
  MAX_TTL_MINUTES,
  MIN_TTL_MINUTES,
  type ApprovalPolicy,
} from "./policy";

/**
 * Four-eyes approval for commands.
 *
 * `dispatchCommand` holds a command as a request when the team policy says so
 * (approval.gate.ts). A different member holding `command:approve` then
 * approves it here, which replays the dispatch as the requester with
 * `origin.approved` set. The request is claimed PENDING -> APPROVED with a
 * conditional update before the replay, so it dispatches at most once and the
 * replay can never be held again.
 *
 * Scheduled runs bypass the gate: a schedule is created by a member who could
 * run the command, and holding every cron tick for a human would make
 * schedules useless. Instead, members without `command:approve` cannot create
 * a schedule whose command the policy would hold (`assertSchedulable`).
 */

const log = logger.child({ module: "approvals" });

export class ApprovalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApprovalError";
  }
}

// ── Policy ──────────────────────────────────────────────────────────────────

export async function getApprovalPolicy(teamId: string): Promise<ApprovalPolicy> {
  const team = await prisma.team.findUniqueOrThrow({
    where: { id: teamId },
    select: {
      approvalMode: true,
      approvalPatterns: true,
      approvalDeviceThreshold: true,
      approvalTtlMinutes: true,
    },
  });
  return {
    mode: team.approvalMode,
    patterns: team.approvalPatterns,
    deviceThreshold: team.approvalDeviceThreshold,
    ttlMinutes: team.approvalTtlMinutes,
  };
}

export async function updateApprovalPolicy(
  actorId: string,
  teamId: string,
  policy: ApprovalPolicy,
): Promise<void> {
  const invalid = validatePatternList(policy.patterns);
  if (invalid) throw new ApprovalError(invalid);
  if (policy.ttlMinutes < MIN_TTL_MINUTES || policy.ttlMinutes > MAX_TTL_MINUTES) {
    throw new ApprovalError(
      `Requests must expire after ${MIN_TTL_MINUTES} to ${MAX_TTL_MINUTES} minutes`,
    );
  }

  const team = await prisma.team.update({
    where: { id: teamId },
    data: {
      approvalMode: ApprovalMode[policy.mode],
      approvalPatterns: policy.patterns,
      approvalDeviceThreshold: policy.deviceThreshold,
      approvalTtlMinutes: policy.ttlMinutes,
    },
    select: { name: true },
  });

  await prisma.auditLog.create({
    data: {
      userId: actorId,
      teamId,
      action: AuditAction.TEAM_SETTINGS_UPDATED,
      targetType: "team",
      targetId: teamId,
      metadata: {
        name: team.name,
        approvalMode: policy.mode,
        approvalPatterns: policy.patterns,
        approvalDeviceThreshold: policy.deviceThreshold,
        approvalTtlMinutes: policy.ttlMinutes,
      },
    },
  });
}

/**
 * Stops a schedule from becoming a way around the gate: scheduled runs are
 * not held, so a member who cannot approve may not schedule a command the
 * policy would hold. Also applies the role allowlist up front.
 */
export async function assertSchedulable(
  userId: string,
  teamId: string,
  canApprove: boolean,
  command: string,
  target: { groupId?: string | null; deviceIds: string[] },
): Promise<void> {
  try {
    await assertCommandAllowed(userId, teamId, command);
  } catch (err) {
    throw new ApprovalError(err instanceof Error ? err.message : "Not allowed");
  }
  if (canApprove) return;

  const policy = await getApprovalPolicy(teamId);
  if (policy.mode === "OFF") return;
  const targetCount = target.groupId
    ? await prisma.device.count({ where: { teamId, groupId: target.groupId } })
    : target.deviceIds.length;
  const decision = evaluatePolicy(policy, command, targetCount);
  if (decision.required) {
    throw new ApprovalError(
      `This command needs approval (${decision.reasons.join("; ")}), so only a member who can approve commands may schedule it`,
    );
  }
}

// ── Requests ────────────────────────────────────────────────────────────────

/**
 * The script/patch markers stored with a held dispatch (written only by the
 * gate), so the approved replay audits and refreshes exactly like a direct run.
 */
function savedOrigin(value: unknown): Pick<DispatchOrigin, "script" | "patch"> {
  if (!value || typeof value !== "object") return {};
  const v = value as { script?: DispatchOrigin["script"]; patch?: unknown };
  return {
    ...(v.script && typeof v.script === "object" ? { script: v.script } : {}),
    ...(v.patch === "security" || v.patch === "all" ? { patch: v.patch } : {}),
  };
}

const REQUEST_INCLUDE = {
  requester: { select: { id: true, name: true, email: true } },
  decidedBy: { select: { id: true, name: true, email: true } },
} as const;

export async function listApprovalRequests(teamId: string, limit = 100) {
  const rows = await prisma.commandApprovalRequest.findMany({
    where: { teamId },
    orderBy: { createdAt: "desc" },
    take: limit,
    include: REQUEST_INCLUDE,
  });
  // The expiry sweep runs every few seconds; never offer to decide the gap.
  const now = Date.now();
  return rows.map((r) =>
    r.status === ApprovalStatus.PENDING && r.expiresAt.getTime() <= now
      ? { ...r, status: ApprovalStatus.EXPIRED }
      : r,
  );
}

/** Pending requests `userId` could decide, i.e. not their own. */
export function countPendingApprovals(teamId: string, userId: string): Promise<number> {
  return prisma.commandApprovalRequest.count({
    where: {
      teamId,
      requesterId: { not: userId },
      status: ApprovalStatus.PENDING,
      expiresAt: { gt: new Date() },
    },
  });
}

export function getApprovalRequest(teamId: string, requestId: string) {
  return prisma.commandApprovalRequest.findFirst({
    where: { id: requestId, teamId },
    include: REQUEST_INCLUDE,
  });
}

async function loadPending(teamId: string, requestId: string) {
  const request = await prisma.commandApprovalRequest.findFirst({
    where: { id: requestId, teamId },
  });
  if (!request) throw new ApprovalError("Request not found");
  if (request.status !== ApprovalStatus.PENDING) {
    throw new ApprovalError(`Request is already ${request.status.toLowerCase()}`);
  }
  if (request.expiresAt.getTime() <= Date.now()) {
    await expireOne(request.id, request.teamId, request.requesterId, request.command);
    throw new ApprovalError("Request has expired");
  }
  return request;
}

/**
 * Moves a request out of PENDING exactly once. Returns false when another
 * decision (or the expiry sweep) got there first.
 */
async function claim(
  requestId: string,
  status: ApprovalStatus,
  deciderId: string | null,
  note: string | null,
): Promise<boolean> {
  const { count } = await prisma.commandApprovalRequest.updateMany({
    where: {
      id: requestId,
      status: ApprovalStatus.PENDING,
      // A decision must land before the deadline, even if the sweep is late.
      ...(status === ApprovalStatus.APPROVED || status === ApprovalStatus.REJECTED
        ? { expiresAt: { gt: new Date() } }
        : {}),
    },
    data: {
      status,
      decidedById: deciderId,
      decidedAt: new Date(),
      decisionNote: note,
    },
  });
  return count === 1;
}

/**
 * Approves and dispatches. The caller has already checked `command:approve`.
 *
 * Everything the original dispatch checked is checked again, because time
 * has passed: the requester must still be a member who may run commands (and
 * pass their role allowlist, inside dispatchCommand), an API token must still
 * be live, and targets are re-resolved within the team.
 *
 * The approver approves the devices they were shown, never more: a per-device
 * replay is pinned to the snapshot taken at request time, and a broadcast
 * (which reaches the whole group) is refused if the group has since grown.
 */
export async function approveRequest(
  approverId: string,
  teamId: string,
  requestId: string,
  note?: string,
): Promise<DispatchOutcome> {
  const request = await loadPending(teamId, requestId);
  if (request.requesterId === approverId) {
    throw new ApprovalError("You cannot approve your own request");
  }
  const decisionNote = note?.trim().slice(0, 500) || null;

  const failure =
    (await revalidateRequester(request)) ?? (await revalidateTargets(request));
  if (!(await claim(request.id, ApprovalStatus.APPROVED, approverId, decisionNote))) {
    throw new ApprovalError("Request was already decided");
  }

  await prisma.auditLog.create({
    data: {
      userId: approverId,
      teamId,
      action: AuditAction.COMMAND_APPROVAL_APPROVED,
      targetType: "approval",
      targetId: request.id,
      metadata: {
        command: request.command,
        requesterId: request.requesterId,
        ...(decisionNote ? { note: decisionNote } : {}),
      },
    },
  });

  let outcome: DispatchOutcome;
  try {
    if (failure) throw new Error(failure);
    outcome = await dispatchCommand(
      request.requesterId,
      teamId,
      {
        command: request.command,
        deviceIds: request.useBroadcastTopic
          ? request.deviceIds
          : request.targetDeviceIds,
        groupId: request.groupId,
        timeoutMs: request.timeoutMs,
        useBroadcastTopic: request.useBroadcastTopic,
      },
      {
        apiTokenId: request.apiTokenId ?? undefined,
        approved: { requestId: request.id, approverId },
        ...savedOrigin(request.dispatchOrigin),
      },
    );
  } catch (err) {
    const error = err instanceof Error ? err.message : "Dispatch failed";
    await prisma.commandApprovalRequest.update({
      where: { id: request.id },
      data: { status: ApprovalStatus.FAILED, error },
    });
    await publishApprovalEvent(teamId, request.id, ApprovalStatus.FAILED, { error });
    log.warn("approved request failed to dispatch", { requestId, error });
    throw new ApprovalError(`Approved, but not dispatched: ${error}`);
  }

  await prisma.commandApprovalRequest.update({
    where: { id: request.id },
    data: { batchId: outcome.batchId },
  });
  await publishApprovalEvent(teamId, request.id, ApprovalStatus.APPROVED, {
    batchId: outcome.batchId,
    dispatched: outcome.dispatched,
  });
  log.info("request approved", {
    requestId,
    batchId: outcome.batchId,
    devices: outcome.dispatched.length,
  });
  return outcome;
}

/** Returns why the requester can no longer run the command, or null. */
async function revalidateRequester(request: {
  teamId: string;
  requesterId: string;
  apiTokenId: string | null;
}): Promise<string | null> {
  const membership = await prisma.teamMember.findFirst({
    where: { teamId: request.teamId, userId: request.requesterId },
    select: { role: { select: { permissions: true } } },
  });
  if (!membership) return "the requester is no longer a member of this team";
  if (!membership.role.permissions.includes("command:execute")) {
    return "the requester can no longer run commands";
  }
  if (request.apiTokenId) {
    const token = await prisma.apiToken.findFirst({
      where: { id: request.apiTokenId, teamId: request.teamId },
      select: { revokedAt: true, expiresAt: true, permissions: true },
    });
    if (
      !token ||
      token.revokedAt ||
      (token.expiresAt && token.expiresAt.getTime() <= Date.now()) ||
      !token.permissions.includes("command:execute")
    ) {
      return "the API token that made the request is no longer valid";
    }
  }
  return null;
}

async function revalidateTargets(request: {
  teamId: string;
  groupId: string | null;
  useBroadcastTopic: boolean;
  targetDeviceIds: string[];
}): Promise<string | null> {
  if (!request.useBroadcastTopic || !request.groupId) return null;
  const added = await prisma.device.count({
    where: {
      teamId: request.teamId,
      groupId: request.groupId,
      deviceId: { notIn: request.targetDeviceIds },
    },
  });
  return added > 0
    ? `${added} device(s) joined the group after the request was made; submit it again`
    : null;
}

/** Rejects a request. The caller has already checked `command:approve`. */
export async function rejectRequest(
  deciderId: string,
  teamId: string,
  requestId: string,
  note?: string,
): Promise<void> {
  const request = await loadPending(teamId, requestId);
  if (request.requesterId === deciderId) {
    // Withdrawing your own request is a cancel, which needs no permission.
    throw new ApprovalError("Cancel your own request instead");
  }
  const decisionNote = note?.trim().slice(0, 500) || null;
  if (!(await claim(request.id, ApprovalStatus.REJECTED, deciderId, decisionNote))) {
    throw new ApprovalError("Request was already decided");
  }
  await prisma.auditLog.create({
    data: {
      userId: deciderId,
      teamId,
      action: AuditAction.COMMAND_APPROVAL_REJECTED,
      targetType: "approval",
      targetId: request.id,
      metadata: {
        command: request.command,
        requesterId: request.requesterId,
        ...(decisionNote ? { note: decisionNote } : {}),
      },
    },
  });
  await publishApprovalEvent(teamId, request.id, ApprovalStatus.REJECTED);
}

/** The requester withdraws their own pending request. */
export async function cancelRequest(
  userId: string,
  teamId: string,
  requestId: string,
): Promise<void> {
  const request = await loadPending(teamId, requestId);
  if (request.requesterId !== userId) {
    throw new ApprovalError("Only the requester can cancel a request");
  }
  if (!(await claim(request.id, ApprovalStatus.CANCELLED, userId, null))) {
    throw new ApprovalError("Request was already decided");
  }
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.COMMAND_APPROVAL_CANCELLED,
      targetType: "approval",
      targetId: request.id,
      metadata: { command: request.command },
    },
  });
  await publishApprovalEvent(teamId, request.id, ApprovalStatus.CANCELLED);
}

async function expireOne(
  requestId: string,
  teamId: string,
  requesterId: string,
  command: string,
): Promise<boolean> {
  if (!(await claim(requestId, ApprovalStatus.EXPIRED, null, null))) return false;
  await prisma.auditLog.create({
    data: {
      // Attributed to the requester: it was their request that lapsed.
      userId: requesterId,
      teamId,
      action: AuditAction.COMMAND_APPROVAL_EXPIRED,
      targetType: "approval",
      targetId: requestId,
      metadata: { command },
    },
  });
  await publishApprovalEvent(teamId, requestId, ApprovalStatus.EXPIRED);
  return true;
}

/** Called from the worker's reaper. Approving also checks lazily. */
export async function expireApprovalRequests(now: Date = new Date()): Promise<number> {
  const stale = await prisma.commandApprovalRequest.findMany({
    where: { status: ApprovalStatus.PENDING, expiresAt: { lte: now } },
    select: { id: true, teamId: true, requesterId: true, command: true },
    take: 200,
  });
  let expired = 0;
  for (const r of stale) {
    if (await expireOne(r.id, r.teamId, r.requesterId, r.command)) expired++;
  }
  if (expired) log.info("approval requests expired", { count: expired });
  return expired;
}
