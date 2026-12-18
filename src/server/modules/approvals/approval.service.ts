import "server-only";
import {
  ApprovalKind,
  ApprovalMode,
  ApprovalStatus,
  AuditAction,
  ScheduleStatus,
} from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  dispatchCommand,
  type DispatchOrigin,
} from "@/server/modules/commands/command.service";
import type { Permission } from "@/server/modules/teams/permissions";
import { removeStored } from "@/server/modules/transfers/storage";
import {
  assertCommandAllowed,
  CommandNotAllowedError,
  loadApprovalPolicy,
  publishApprovalEvent,
  recordRequest,
} from "./approval.gate";
import {
  evaluatePolicy,
  isActionAllowedForRole,
  policyWeakenings,
  samePolicy,
  validatePatternList,
  MAX_TTL_MINUTES,
  MIN_TTL_MINUTES,
  type ApprovalPolicy,
  type GatedAction,
} from "./policy";
import {
  agentUpdatePayloadSchema,
  filePullPayloadSchema,
  filePushPayloadSchema,
  policyChangePayloadSchema,
  terminalPayloadSchema,
  TERMINAL_GRANT_MINUTES,
} from "./request-payload";

/**
 * Four-eyes approval.
 *
 * Commands: `dispatchCommand` holds a command as a request when the team
 * policy says so (approval.gate.ts). A different member holding
 * `command:approve` then approves it here, which replays the dispatch as the
 * requester with `origin.approved` set.
 *
 * The paths that do not go through `dispatchCommand` are held the same way,
 * as other kinds of request: TERMINAL (approval leaves the requester a
 * single-use grant to open one shell; the approver never gets it),
 * FILE_PUSH (the staged upload waits for the decision; approval issues the
 * transfer, with a fresh token, as the requester), FILE_PULL and AGENT_UPDATE
 * (replayed as the requester). POLICY_CHANGE holds a change that weakens the
 * policy itself.
 *
 * Every kind is claimed PENDING -> APPROVED with a conditional update before
 * it is carried out, so it happens at most once and the replay can never be
 * held again. Everything the original request checked is checked again first,
 * because time has passed.
 *
 * Scheduled runs bypass the gate: a schedule is created by a member who could
 * run the command, and holding every cron tick for a human would make
 * schedules useless. Instead, members without `command:approve` cannot create
 * or resume a schedule whose command the policy would hold
 * (`assertSchedulable`), and tightening the policy pauses such schedules
 * (`pauseSchedulesHeldByPolicy`).
 */

const log = logger.child({ module: "approvals" });

export class ApprovalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApprovalError";
  }
}

// ── Policy ──────────────────────────────────────────────────────────────────

export function getApprovalPolicy(teamId: string): Promise<ApprovalPolicy> {
  return loadApprovalPolicy(teamId);
}

export type PolicyUpdateResult =
  | { status: "unchanged" }
  | {
      status: "applied";
      pausedSchedules: number;
      /**
       * Set when the change weakened the policy but no other member could
       * approve it, so it was applied alone (and audited as such).
       */
      unreviewed: boolean;
      weakenings: string[];
    }
  | { status: "pending"; requestId: string; expiresAt: string; weakenings: string[] };

/**
 * Changes the policy. Tightening applies at once. Weakening becomes a
 * POLICY_CHANGE request that a different member holding both
 * `team:manage_settings` and `command:approve` must approve, so one account
 * cannot switch the gate off alone. When no such member exists the change is
 * applied anyway, rather than locking the team out of its own settings, and
 * audited under a distinct action.
 */
export async function updateApprovalPolicy(
  actorId: string,
  teamId: string,
  policy: ApprovalPolicy,
): Promise<PolicyUpdateResult> {
  const invalid = validatePatternList(policy.patterns);
  if (invalid) throw new ApprovalError(invalid);
  if (policy.ttlMinutes < MIN_TTL_MINUTES || policy.ttlMinutes > MAX_TTL_MINUTES) {
    throw new ApprovalError(
      `Requests must expire after ${MIN_TTL_MINUTES} to ${MAX_TTL_MINUTES} minutes`,
    );
  }

  const before = await getApprovalPolicy(teamId);
  if (samePolicy(before, policy)) return { status: "unchanged" };

  const weakenings = policyWeakenings(before, policy);
  if (weakenings.length === 0) {
    const pausedSchedules = await applyPolicy(actorId, teamId, before, policy, {});
    return { status: "applied", pausedSchedules, unreviewed: false, weakenings };
  }

  if ((await countPolicyApprovers(teamId, actorId)) === 0) {
    const pausedSchedules = await applyPolicy(actorId, teamId, before, policy, {
      unreviewed: weakenings,
    });
    log.warn("approval policy weakened without a second approver", { teamId, weakenings });
    return { status: "applied", pausedSchedules, unreviewed: true, weakenings };
  }

  const summary = `[approval policy] ${weakenings.join("; ")}`.slice(0, 1000);
  try {
    const held = await recordRequest(actorId, teamId, before.ttlMinutes, {
      data: {
        kind: ApprovalKind.POLICY_CHANGE,
        command: summary,
        timeoutMs: 0,
        reasons: ["weakens the approval policy"],
        payload: { before: { ...before }, after: { ...policy }, weakenings },
      },
      audit: {
        kind: ApprovalKind.POLICY_CHANGE,
        command: summary,
        before: { ...before },
        after: { ...policy },
        weakenings,
      },
    });
    return { status: "pending", requestId: held.requestId, expiresAt: held.expiresAt, weakenings };
  } catch (err) {
    if (err instanceof CommandNotAllowedError) throw new ApprovalError(err.message);
    throw err;
  }
}

/**
 * Other members who could approve a policy change by `actorId`: not the
 * actor's own invitees, nor anyone still in the new-member cooldown.
 */
async function countPolicyApprovers(teamId: string, actorId: string): Promise<number> {
  const hours = env.APPROVAL_NEW_MEMBER_COOLDOWN_HOURS;
  return prisma.teamMember.count({
    where: {
      teamId,
      userId: { not: actorId },
      role: { permissions: { hasEvery: ["team:manage_settings", "command:approve"] } },
      OR: [{ invitedById: null }, { invitedById: { not: actorId } }],
      ...(hours > 0
        ? {
            NOT: {
              invitedById: { not: null },
              joinedAt: { gt: new Date(Date.now() - hours * 3_600_000) },
            },
          }
        : {}),
    },
  });
}

/**
 * Writes the new policy if the stored one is still `before` (a lost race
 * fails rather than overwriting someone else's change), audits the change
 * with both values, and pauses schedules the new policy would hold.
 */
async function applyPolicy(
  actorId: string,
  teamId: string,
  before: ApprovalPolicy,
  after: ApprovalPolicy,
  extra: { approval?: { requestId: string; approverId: string }; unreviewed?: string[] },
): Promise<number> {
  const { count } = await prisma.team.updateMany({
    where: {
      id: teamId,
      approvalMode: ApprovalMode[before.mode],
      approvalPatterns: { equals: before.patterns },
      approvalDeviceThreshold: before.deviceThreshold,
      approvalTtlMinutes: before.ttlMinutes,
      approvalForTerminal: before.requireForTerminal,
      approvalForFilePush: before.requireForFilePush,
      approvalForAiProposals: before.requireForAiProposals,
    },
    data: {
      approvalMode: ApprovalMode[after.mode],
      approvalPatterns: after.patterns,
      approvalDeviceThreshold: after.deviceThreshold,
      approvalTtlMinutes: after.ttlMinutes,
      approvalForTerminal: after.requireForTerminal,
      approvalForFilePush: after.requireForFilePush,
      approvalForAiProposals: after.requireForAiProposals,
    },
  });
  if (count !== 1) {
    throw new ApprovalError("The approval policy changed in the meantime; reload and try again");
  }

  const team = await prisma.team.findUniqueOrThrow({
    where: { id: teamId },
    select: { name: true },
  });
  await prisma.auditLog.create({
    data: {
      userId: actorId,
      teamId,
      action: extra.unreviewed
        ? AuditAction.APPROVAL_POLICY_UNREVIEWED
        : AuditAction.TEAM_SETTINGS_UPDATED,
      targetType: "team",
      targetId: teamId,
      metadata: {
        name: team.name,
        approvalPolicy: true,
        before: { ...before },
        after: { ...after },
        // The flat fields predate before/after; audit sinks may read them.
        approvalMode: after.mode,
        approvalPatterns: after.patterns,
        approvalDeviceThreshold: after.deviceThreshold,
        approvalTtlMinutes: after.ttlMinutes,
        ...(extra.unreviewed ? { weakenings: extra.unreviewed } : {}),
        ...(extra.approval
          ? {
              approvalRequestId: extra.approval.requestId,
              approvedBy: extra.approval.approverId,
            }
          : {}),
      },
    },
  });

  return pauseSchedulesHeldByPolicy(actorId, teamId, after, extra.approval?.requestId);
}

interface SchedulableTarget {
  command: string;
  groupId: string | null;
  deviceIds: string[];
  /** Patch schedules build their command at run time; `command` is a label. */
  patchScope: string | null;
}

/**
 * Why `policy` would hold a schedule's runs if they were not exempt, or an
 * empty list. The one evaluation behind `assertSchedulable` and the pause on
 * tightening, so the two can never disagree.
 */
async function scheduleHoldReasons(
  teamId: string,
  policy: ApprovalPolicy,
  schedule: SchedulableTarget,
): Promise<string[]> {
  if (policy.mode === "OFF") return [];
  if (schedule.patchScope) {
    return ["patch runs build their command at run time, so any approval policy covers them"];
  }
  const targetCount = schedule.groupId
    ? await prisma.device.count({ where: { teamId, groupId: schedule.groupId } })
    : schedule.deviceIds.length;
  return evaluatePolicy(policy, schedule.command, targetCount).reasons;
}

/**
 * Pauses active schedules whose runs `policy` would hold and whose creator
 * cannot approve: they would otherwise keep running past a gate their
 * creator could no longer schedule them through. One audit entry each.
 * Resuming goes through `assertSchedulable` again.
 */
export async function pauseSchedulesHeldByPolicy(
  actorId: string,
  teamId: string,
  policy: ApprovalPolicy,
  approvalRequestId?: string,
): Promise<number> {
  if (policy.mode === "OFF") return 0;
  const schedules = await prisma.schedule.findMany({
    where: { teamId, status: ScheduleStatus.ACTIVE },
    select: {
      id: true,
      name: true,
      command: true,
      groupId: true,
      deviceIds: true,
      patchScope: true,
      userId: true,
    },
  });
  if (schedules.length === 0) return 0;

  // A creator who has left the team counts as unable to approve.
  const approvers = new Set(
    (
      await prisma.teamMember.findMany({
        where: {
          teamId,
          userId: { in: [...new Set(schedules.map((s) => s.userId))] },
          role: { permissions: { has: "command:approve" } },
        },
        select: { userId: true },
      })
    ).map((m) => m.userId),
  );

  let paused = 0;
  for (const s of schedules) {
    if (approvers.has(s.userId)) continue;
    const reasons = await scheduleHoldReasons(teamId, policy, s);
    if (reasons.length === 0) continue;
    const { count } = await prisma.schedule.updateMany({
      where: { id: s.id, status: ScheduleStatus.ACTIVE },
      data: { status: ScheduleStatus.PAUSED, nextRunAt: null },
    });
    if (count !== 1) continue;
    await prisma.auditLog.create({
      data: {
        userId: actorId,
        teamId,
        action: AuditAction.SCHEDULE_PAUSED_BY_POLICY,
        targetType: "schedule",
        targetId: s.id,
        metadata: {
          name: s.name,
          command: s.command,
          reasons,
          createdBy: s.userId,
          ...(approvalRequestId ? { approvalRequestId } : {}),
        },
      },
    });
    paused++;
  }
  if (paused) log.info("schedules paused by approval policy", { teamId, paused });
  return paused;
}

/**
 * Stops a schedule from becoming a way around the gate: scheduled runs are
 * not held, so a member who cannot approve may not schedule (or resume) a
 * command the policy would hold. Also applies the role allowlist up front.
 */
export async function assertSchedulable(
  userId: string,
  teamId: string,
  canApprove: boolean,
  command: string,
  target: { groupId?: string | null; deviceIds: string[]; patchScope?: string | null },
): Promise<void> {
  // A patch schedule's command is a label; its real commands meet the
  // allowlist at run time, inside dispatchCommand.
  if (!target.patchScope) {
    try {
      await assertCommandAllowed(userId, teamId, command);
    } catch (err) {
      throw new ApprovalError(err instanceof Error ? err.message : "Not allowed");
    }
  }
  if (canApprove) return;

  const policy = await getApprovalPolicy(teamId);
  const reasons = await scheduleHoldReasons(teamId, policy, {
    command,
    groupId: target.groupId ?? null,
    deviceIds: target.deviceIds,
    patchScope: target.patchScope ?? null,
  });
  if (reasons.length === 0) return;
  throw new ApprovalError(
    target.patchScope
      ? "The team's approval policy is on, so only a member who can approve commands may schedule patch runs"
      : `This command needs approval (${reasons.join("; ")}), so only a member who can approve commands may schedule it`,
  );
}

// ── Requests ────────────────────────────────────────────────────────────────

/**
 * The script/patch/firewall markers stored with a held dispatch (written only by the
 * gate), so the approved replay audits and refreshes exactly like a direct run.
 */
function savedOrigin(value: unknown): Pick<DispatchOrigin, "script" | "patch" | "firewall" | "hostAccess" | "ai"> {
  if (!value || typeof value !== "object") return {};
  const v = value as {
    script?: DispatchOrigin["script"];
    patch?: unknown;
    firewall?: unknown;
    hostAccess?: unknown;
    ai?: unknown;
  };
  const ai = v.ai && typeof v.ai === "object" ? (v.ai as Record<string, unknown>) : null;
  return {
    ...(v.script && typeof v.script === "object" ? { script: v.script } : {}),
    ...(v.patch === "security" || v.patch === "all" || v.patch === "packages" ? { patch: v.patch } : {}),
    ...(typeof v.firewall === "string" && v.firewall ? { firewall: v.firewall.slice(0, 300) } : {}),
    ...(typeof v.hostAccess === "string" && v.hostAccess ? { hostAccess: v.hostAccess.slice(0, 300) } : {}),
    ...(ai && typeof ai.sessionId === "string" && typeof ai.proposalId === "string"
      ? { ai: { sessionId: ai.sessionId, proposalId: ai.proposalId } }
      : {}),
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
  return rows.map((r) => ({
    ...r,
    status:
      r.status === ApprovalStatus.PENDING && r.expiresAt.getTime() <= now
        ? ApprovalStatus.EXPIRED
        : r.status,
    /** An approved terminal grant that can still be spent. */
    grantLive:
      r.kind === ApprovalKind.TERMINAL &&
      r.status === ApprovalStatus.APPROVED &&
      r.grantUsedAt === null &&
      r.grantExpiresAt !== null &&
      r.grantExpiresAt.getTime() > now,
  }));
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

type RequestRow = NonNullable<
  Awaited<ReturnType<typeof prisma.commandApprovalRequest.findFirst>>
>;

async function loadPending(teamId: string, requestId: string): Promise<RequestRow> {
  const request = await prisma.commandApprovalRequest.findFirst({
    where: { id: requestId, teamId },
  });
  if (!request) throw new ApprovalError("Request not found");
  if (request.status !== ApprovalStatus.PENDING) {
    throw new ApprovalError(`Request is already ${request.status.toLowerCase()}`);
  }
  if (request.expiresAt.getTime() <= Date.now()) {
    await expireOne(request);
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

/** What the requester must still hold for each kind to be carried out. */
const REQUIRED_PERMISSION: Record<ApprovalKind, Permission> = {
  COMMAND: "command:execute",
  TERMINAL: "terminal:open",
  FILE_PUSH: "file:transfer",
  FILE_PULL: "file:transfer",
  AGENT_UPDATE: "device:update_agent",
  POLICY_CHANGE: "team:manage_settings",
};

/**
 * The decider's own authority, checked here as well as by the action so a
 * new caller cannot skip it. A policy change needs both halves: the right to
 * change settings and the right to approve.
 */
async function assertDecider(deciderId: string, teamId: string, kind: ApprovalKind) {
  const membership = await prisma.teamMember.findFirst({
    where: { teamId, userId: deciderId },
    select: { role: { select: { permissions: true } } },
  });
  const perms = membership?.role.permissions ?? [];
  if (!perms.includes("command:approve")) {
    throw new ApprovalError("Your role cannot decide approval requests");
  }
  if (kind === ApprovalKind.POLICY_CHANGE && !perms.includes("team:manage_settings")) {
    throw new ApprovalError(
      "Deciding a policy change needs both Approve commands and Manage team settings",
    );
  }
}

/**
 * Shadow accounts. An insider who can invite could invite an address they
 * control and approve their own requests from it, so an approval is refused
 * when the approver was invited by anyone whose request it is (`principals`:
 * the requester, and for a schedule its creator too), and for a short while
 * after anyone joins by invite (APPROVAL_NEW_MEMBER_COOLDOWN_HOURS), so the
 * join sits in the audit log before it can matter.
 *
 * Only approving is limited: rejecting carries nothing out. Direct inviter
 * only; a chain (A invites B who invites C) is not followed, since in most
 * teams every chain ends at the Owner and nobody could approve them at all.
 */
export async function independenceProblem(
  approverId: string,
  teamId: string,
  principals: readonly string[],
): Promise<string | null> {
  const membership = await prisma.teamMember.findFirst({
    where: { teamId, userId: approverId },
    select: { invitedById: true, joinedAt: true },
  });
  if (!membership?.invitedById) return null;
  if (principals.includes(membership.invitedById)) {
    return "You were invited to this team by the requester, so you cannot approve their requests";
  }
  const hours = env.APPROVAL_NEW_MEMBER_COOLDOWN_HOURS;
  if (hours > 0 && membership.joinedAt.getTime() > Date.now() - hours * 3_600_000) {
    return `Members who joined by invite cannot approve requests during their first ${hours} hours`;
  }
  return null;
}

export interface ApprovalOutcome {
  kind: ApprovalKind;
  /** What happened, for the approver. */
  message: string;
  /** COMMAND only: the dispatched batch. */
  batchId: string | null;
  /** Commands published on approval, so a console can follow them. */
  dispatched: { deviceId: string; commandId: string }[];
}

/**
 * Approves a request and carries it out as the requester. The caller has
 * already checked `command:approve`; this checks it again.
 *
 * Everything the original request checked is checked again, because time has
 * passed: the requester must still be a member who holds the permission for
 * the kind (and whose role allowlist still permits it), an API token must
 * still be live, and targets are re-resolved within the team.
 *
 * For a command, the approver approves the devices they were shown, never
 * more: a per-device replay is pinned to the snapshot taken at request time,
 * and a broadcast (which reaches the whole group) is refused if the group has
 * since grown.
 */
export async function approveRequest(
  approverId: string,
  teamId: string,
  requestId: string,
  note?: string,
  /** Where the decision was made ("telegram"); recorded on the audit entry. */
  meta: { channel?: string } = {},
): Promise<ApprovalOutcome> {
  const request = await loadPending(teamId, requestId);
  if (request.requesterId === approverId) {
    throw new ApprovalError("You cannot approve your own request");
  }
  await assertDecider(approverId, teamId, request.kind);
  const dependent = await independenceProblem(approverId, teamId, await principalsOf(request));
  if (dependent) throw new ApprovalError(dependent);
  const decisionNote = note?.trim().slice(0, 500) || null;

  const failure = await precheck(request);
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
        ...(request.kind !== ApprovalKind.COMMAND ? { kind: request.kind } : {}),
        command: request.command,
        requesterId: request.requesterId,
        ...(decisionNote ? { note: decisionNote } : {}),
        ...(meta.channel ? { channel: meta.channel } : {}),
      },
    },
  });

  let outcome: ApprovalOutcome;
  try {
    if (failure) throw new Error(failure);
    outcome = await carryOut(request, approverId);
  } catch (err) {
    const error = err instanceof Error ? err.message : "Dispatch failed";
    await prisma.commandApprovalRequest.update({
      where: { id: request.id },
      data: { status: ApprovalStatus.FAILED, error },
    });
    await releaseResources(request);
    await publishApprovalEvent(teamId, request.id, ApprovalStatus.FAILED, { error });
    log.warn("approved request failed", { requestId, kind: request.kind, error });
    throw new ApprovalError(`Approved, but not carried out: ${error}`);
  }

  if (outcome.batchId) {
    await prisma.commandApprovalRequest.update({
      where: { id: request.id },
      data: { batchId: outcome.batchId },
    });
  }
  await publishApprovalEvent(teamId, request.id, ApprovalStatus.APPROVED, {
    batchId: outcome.batchId,
    dispatched: outcome.dispatched,
  });
  log.info("request approved", {
    requestId,
    kind: request.kind,
    devices: outcome.dispatched.length,
  });
  return outcome;
}

/** Whose request this is, for the independence rule: the requester. */
async function principalsOf(request: RequestRow): Promise<string[]> {
  return [request.requesterId];
}

/** Returns why the request can no longer be carried out, or null. */
async function precheck(request: RequestRow): Promise<string | null> {
  const kind = request.kind;
  const action: GatedAction | undefined =
    kind === ApprovalKind.COMMAND || kind === ApprovalKind.POLICY_CHANGE ? undefined : kind;
  const requester = await revalidateRequester(request, REQUIRED_PERMISSION[kind], action);
  if (requester) return requester;

  switch (kind) {
    case ApprovalKind.COMMAND:
      return revalidateTargets(request);
    case ApprovalKind.TERMINAL: {
      const p = terminalPayloadSchema.safeParse(request.payload);
      if (!p.success) return "the request is malformed";
      return (await teamDevice(request.teamId, p.data.deviceId))
        ? null
        : "the device is no longer in this team";
    }
    case ApprovalKind.FILE_PUSH:
    case ApprovalKind.FILE_PULL: {
      const schema = kind === ApprovalKind.FILE_PUSH ? filePushPayloadSchema : filePullPayloadSchema;
      const p = schema.safeParse(request.payload);
      if (!p.success) return "the request is malformed";
      const device = await teamDevice(request.teamId, p.data.deviceId);
      if (!device) return "the device is no longer in this team";
      return device.status === "ONLINE" ? null : "the device is offline";
    }
    case ApprovalKind.AGENT_UPDATE: {
      const p = agentUpdatePayloadSchema.safeParse(request.payload);
      if (!p.success) return "the request is malformed";
      const device = await teamDevice(request.teamId, p.data.deviceId);
      if (!device) return "the device is no longer in this team";
      if (device.status !== "ONLINE") return "the device is offline";
      const { availableUpdate } = await import(
        "@/server/modules/devices/agent-update.service"
      );
      const release = await availableUpdate(device);
      if (!release) return "there is no longer a newer signed release for this device";
      // The approver approved one version; a different one needs its own request.
      if (release.version !== p.data.to) {
        return `the release on offer is now ${release.version}, not ${p.data.to}; request it again`;
      }
      return null;
    }
    case ApprovalKind.POLICY_CHANGE: {
      const p = policyChangePayloadSchema.safeParse(request.payload);
      if (!p.success) return "the request is malformed";
      const current = await getApprovalPolicy(request.teamId);
      return samePolicy(current, p.data.before)
        ? null
        : "the policy has changed since this request was made; submit the change again";
    }
  }
}

function teamDevice(teamId: string, publicDeviceId: string) {
  return prisma.device.findFirst({
    where: { teamId, deviceId: publicDeviceId },
    select: { deviceId: true, name: true, status: true, arch: true, agentVersion: true },
  });
}

/** Carries out a claimed request as its requester. Throws on failure. */
async function carryOut(request: RequestRow, approverId: string): Promise<ApprovalOutcome> {
  const actor = { userId: request.requesterId, teamId: request.teamId };
  const kind = request.kind;

  switch (kind) {
    case ApprovalKind.COMMAND: {
      const outcome = await dispatchCommand(
        request.requesterId,
        request.teamId,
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
      const n = outcome.dispatched.length;
      return {
        kind,
        message: `Approved and dispatched to ${n} device${n === 1 ? "" : "s"}.`,
        batchId: outcome.batchId,
        dispatched: outcome.dispatched,
      };
    }

    case ApprovalKind.TERMINAL: {
      // Just-in-time access: nothing runs now. The requester's next open on
      // this device spends the grant (see consumeTerminalGrant).
      const p = terminalPayloadSchema.parse(request.payload);
      await prisma.commandApprovalRequest.update({
        where: { id: request.id },
        data: { grantExpiresAt: new Date(Date.now() + TERMINAL_GRANT_MINUTES * 60_000) },
      });
      return {
        kind,
        message: `Approved. The requester can open one terminal on ${p.deviceName} in the next ${TERMINAL_GRANT_MINUTES} minutes.`,
        batchId: null,
        dispatched: [],
      };
    }

    case ApprovalKind.FILE_PUSH: {
      const p = filePushPayloadSchema.parse(request.payload);
      const { issueApprovedPush } = await import(
        "@/server/modules/transfers/transfer.service"
      );
      const issued = await issueApprovedPush(actor, request.id, {
        deviceId: p.deviceId,
        remotePath: p.remotePath,
        mode: p.mode,
        stored: { key: p.storageKey, size: p.size, sha256: p.sha256 },
      });
      return {
        kind,
        message: `Approved. ${p.deviceName} is fetching ${p.remotePath}.`,
        batchId: null,
        dispatched: [{ deviceId: p.deviceId, commandId: issued.commandId }],
      };
    }

    case ApprovalKind.FILE_PULL: {
      const p = filePullPayloadSchema.parse(request.payload);
      const { issueApprovedPull } = await import(
        "@/server/modules/transfers/transfer.service"
      );
      const issued = await issueApprovedPull(actor, request.id, {
        deviceId: p.deviceId,
        remotePath: p.remotePath,
      });
      return {
        kind,
        message: `Approved. ${p.deviceName} is sending ${p.remotePath}.`,
        batchId: null,
        dispatched: [{ deviceId: p.deviceId, commandId: issued.commandId }],
      };
    }

    case ApprovalKind.AGENT_UPDATE: {
      const p = agentUpdatePayloadSchema.parse(request.payload);
      const { requestAgentUpdate } = await import(
        "@/server/modules/devices/agent-update.service"
      );
      const res = await requestAgentUpdate(actor, p.deviceId, {
        approvedRequestId: request.id,
      });
      if ("approval" in res) throw new Error("the update was held again");
      return {
        kind,
        message: `Approved. ${p.deviceName} is updating to ${res.version}.`,
        batchId: null,
        dispatched: [{ deviceId: p.deviceId, commandId: res.commandId }],
      };
    }

    case ApprovalKind.POLICY_CHANGE: {
      const p = policyChangePayloadSchema.parse(request.payload);
      const paused = await applyPolicy(request.requesterId, request.teamId, p.before, p.after, {
        approval: { requestId: request.id, approverId },
      });
      return {
        kind,
        message:
          "Approved. The new approval policy is in effect" +
          (paused ? `; ${paused} schedule${paused === 1 ? " was" : "s were"} paused.` : "."),
        batchId: null,
        dispatched: [],
      };
    }
  }
}

/**
 * Frees what a request holds once it will never be carried out. Only a held
 * push holds anything: its staged upload, which no transfer row owns yet.
 */
async function releaseResources(request: { kind: ApprovalKind; payload: unknown }) {
  if (request.kind !== ApprovalKind.FILE_PUSH) return;
  const p = filePushPayloadSchema.safeParse(request.payload);
  if (!p.success) return;
  await removeStored(p.data.storageKey).catch((err) =>
    log.warn("staged upload not removed", { error: String(err) }),
  );
}

/** Returns why the requester can no longer do what they asked, or null. */
async function revalidateRequester(
  request: { teamId: string; requesterId: string; apiTokenId: string | null },
  permission: Permission,
  action?: GatedAction,
): Promise<string | null> {
  const membership = await prisma.teamMember.findFirst({
    where: { teamId: request.teamId, userId: request.requesterId },
    select: { role: { select: { permissions: true, commandAllowlist: true } } },
  });
  if (!membership) return "the requester is no longer a member of this team";
  if (!membership.role.permissions.includes(permission)) {
    return permission === "command:execute"
      ? "the requester can no longer run commands"
      : `the requester no longer holds the ${permission} permission`;
  }
  if (action && !isActionAllowedForRole(action, membership.role.commandAllowlist)) {
    return "the requester's role now has a command allowlist, which rules this out";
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
      !token.permissions.includes(permission)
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
  meta: { channel?: string } = {},
): Promise<void> {
  const request = await loadPending(teamId, requestId);
  if (request.requesterId === deciderId) {
    // Withdrawing your own request is a cancel, which needs no permission.
    throw new ApprovalError("Cancel your own request instead");
  }
  await assertDecider(deciderId, teamId, request.kind);
  const decisionNote = note?.trim().slice(0, 500) || null;
  if (!(await claim(request.id, ApprovalStatus.REJECTED, deciderId, decisionNote))) {
    throw new ApprovalError("Request was already decided");
  }
  await releaseResources(request);
  await prisma.auditLog.create({
    data: {
      userId: deciderId,
      teamId,
      action: AuditAction.COMMAND_APPROVAL_REJECTED,
      targetType: "approval",
      targetId: request.id,
      metadata: {
        ...(request.kind !== ApprovalKind.COMMAND ? { kind: request.kind } : {}),
        command: request.command,
        requesterId: request.requesterId,
        ...(decisionNote ? { note: decisionNote } : {}),
        ...(meta.channel ? { channel: meta.channel } : {}),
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
  await releaseResources(request);
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.COMMAND_APPROVAL_CANCELLED,
      targetType: "approval",
      targetId: request.id,
      metadata: {
        ...(request.kind !== ApprovalKind.COMMAND ? { kind: request.kind } : {}),
        command: request.command,
      },
    },
  });
  await publishApprovalEvent(teamId, request.id, ApprovalStatus.CANCELLED);
}

async function expireOne(request: {
  id: string;
  teamId: string;
  requesterId: string;
  command: string;
  kind: ApprovalKind;
  payload: unknown;
}): Promise<boolean> {
  if (!(await claim(request.id, ApprovalStatus.EXPIRED, null, null))) return false;
  await releaseResources(request);
  await prisma.auditLog.create({
    data: {
      // Attributed to the requester: it was their request that lapsed.
      userId: request.requesterId,
      teamId: request.teamId,
      action: AuditAction.COMMAND_APPROVAL_EXPIRED,
      targetType: "approval",
      targetId: request.id,
      metadata: {
        ...(request.kind !== ApprovalKind.COMMAND ? { kind: request.kind } : {}),
        command: request.command,
      },
    },
  });
  await publishApprovalEvent(request.teamId, request.id, ApprovalStatus.EXPIRED);
  return true;
}

/** Called from the worker's reaper. Approving also checks lazily. */
export async function expireApprovalRequests(now: Date = new Date()): Promise<number> {
  const stale = await prisma.commandApprovalRequest.findMany({
    where: { status: ApprovalStatus.PENDING, expiresAt: { lte: now } },
    select: {
      id: true,
      teamId: true,
      requesterId: true,
      command: true,
      kind: true,
      payload: true,
    },
    take: 200,
  });
  let expired = 0;
  for (const r of stale) {
    if (await expireOne(r)) expired++;
  }
  if (expired) log.info("approval requests expired", { count: expired });
  return expired;
}
