import "server-only";
import { AiProposalStatus, AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { dispatchCommandSchema } from "@/server/modules/commands/command.schema";
import { dispatchCommand, type DispatchOutcome } from "@/server/modules/commands/command.service";
import { AiError } from "./provider";

const log = logger.child({ module: "ai-proposals" });

/**
 * Proposals: commands the model suggested.
 *
 * Recording one is the most the model can do. Running one is a separate,
 * human action (`runProposal`, behind `command:execute`) that goes through
 * `dispatchCommand` with the human as requester, so the role allowlist, the
 * approval policy, the rate limit and the audit trail all apply exactly as
 * for a typed command. The dispatch is marked `origin.ai`, and the team's
 * `approvalForAiProposals` setting (on by default) holds it for a second
 * member whatever the mode.
 */

export const MAX_PROPOSALS_PER_TURN = 10;

export interface ProposalView {
  id: string;
  command: string;
  rationale: string;
  deviceIds: string[];
  status: AiProposalStatus;
  createdAt: string;
}

export function toProposalView(p: {
  id: string;
  command: string;
  rationale: string;
  deviceIds: string[];
  status: AiProposalStatus;
  createdAt: Date;
}): ProposalView {
  return {
    id: p.id,
    command: p.command,
    rationale: p.rationale,
    deviceIds: p.deviceIds,
    status: p.status,
    createdAt: p.createdAt.toISOString(),
  };
}

/** Records a proposal from the model. Never dispatches. */
export async function recordProposal(input: {
  teamId: string;
  userId: string;
  sessionId: string;
  command: string;
  rationale: string;
  /** Already resolved against the team. */
  deviceIds: string[];
}): Promise<ProposalView> {
  const row = await prisma.aiProposal.create({
    data: {
      teamId: input.teamId,
      userId: input.userId,
      sessionId: input.sessionId,
      command: input.command.slice(0, 4000),
      rationale: input.rationale.slice(0, 500),
      deviceIds: input.deviceIds.slice(0, 50),
    },
  });
  return toProposalView(row);
}

export interface RunProposalResult {
  outcome: DispatchOutcome;
  proposal: ProposalView;
}

/**
 * Runs a proposal on targets a human chose. The caller has already checked
 * `command:execute` for the human; `dispatchCommand` re-checks everything
 * else. Only the member whose session it is may run it.
 */
export async function runProposal(
  actor: { userId: string; teamId: string },
  proposalId: string,
  target: { deviceIds: string[]; groupId?: string | null; broadcast?: boolean; timeoutMs?: number },
  /** Where the human pressed Run ("telegram"); recorded on the audit entry. */
  opts: { channel?: string } = {},
): Promise<RunProposalResult> {
  const proposal = await prisma.aiProposal.findFirst({
    where: { id: proposalId, teamId: actor.teamId, userId: actor.userId },
  });
  if (!proposal) throw new AiError("Proposal not found", "not_found");
  if (proposal.status === AiProposalStatus.DISMISSED) {
    throw new AiError("This proposal was dismissed", "invalid");
  }

  const parsed = dispatchCommandSchema.safeParse({
    // The stored text, never a client-supplied one: what was proposed is
    // what runs, and the audit links the two.
    command: proposal.command,
    deviceIds: target.groupId ? [] : target.deviceIds,
    groupId: target.groupId ?? null,
    useBroadcastTopic: Boolean(target.broadcast && target.groupId),
    timeoutMs: target.timeoutMs ?? 60_000,
  });
  if (!parsed.success) {
    throw new AiError(parsed.error.issues[0]?.message ?? "Invalid target", "invalid");
  }

  const ai = { sessionId: proposal.sessionId, proposalId: proposal.id };
  const channel = opts.channel && opts.channel !== "web" ? { channel: opts.channel.slice(0, 32) } : {};
  let outcome: DispatchOutcome;
  try {
    // No `reason`: approvers read that as the requester's own words, and the
    // rationale is model text. The hold reason already names the assistant.
    outcome = await dispatchCommand(actor.userId, actor.teamId, parsed.data, { ai });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Dispatch failed";
    await prisma.aiProposal.update({
      where: { id: proposal.id },
      data: { status: AiProposalStatus.FAILED, error: message.slice(0, 500), decidedAt: new Date() },
    });
    await audit(actor, proposal.id, { ...ai, ...channel, command: proposal.command, outcome: "rejected", error: message.slice(0, 300) });
    throw err;
  }

  const status = outcome.approval ? AiProposalStatus.HELD : AiProposalStatus.DISPATCHED;
  const updated = await prisma.aiProposal.update({
    where: { id: proposal.id },
    data: {
      status,
      batchId: outcome.batchId || null,
      approvalRequestId: outcome.approval?.requestId ?? null,
      error: null,
      decidedAt: new Date(),
    },
  });
  await audit(actor, proposal.id, {
    ...ai,
    ...channel,
    command: proposal.command,
    outcome: outcome.approval ? "held" : "dispatched",
    ...(outcome.approval ? { approvalRequestId: outcome.approval.requestId } : { batchId: outcome.batchId }),
    devices: outcome.dispatched.length,
  });
  log.info("ai proposal run", { proposalId: proposal.id, status });
  return { outcome, proposal: toProposalView(updated) };
}

export async function dismissProposal(actor: { userId: string; teamId: string }, proposalId: string) {
  const { count } = await prisma.aiProposal.updateMany({
    where: { id: proposalId, teamId: actor.teamId, userId: actor.userId, status: AiProposalStatus.PROPOSED },
    data: { status: AiProposalStatus.DISMISSED, decidedAt: new Date() },
  });
  if (count === 0) throw new AiError("Proposal not found or already used", "not_found");
}

async function audit(
  actor: { userId: string; teamId: string },
  proposalId: string,
  metadata: { sessionId: string; proposalId: string; command: string; outcome: string; [k: string]: string | number | undefined },
) {
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.AI_PROPOSAL_RUN,
      targetType: "ai_proposal",
      targetId: proposalId,
      metadata: Object.fromEntries(Object.entries(metadata).filter(([, v]) => v !== undefined)),
    },
  });
}
