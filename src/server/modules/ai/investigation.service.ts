import "server-only";
import { Prisma } from "@/generated/prisma/client";
import { AiRunStatus, AlertMetric, AuditAction } from "@/generated/prisma/enums";
import { env, isAiConfigured } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { METRIC_LABELS, sendTeamNotification, type Reading } from "@/server/modules/alerts/alert.service";
import type { Permission } from "@/server/modules/teams/permissions";
import { loadAgentActor } from "./agent.service";
import { formatAiNotification, queueDecision, runAsDecision } from "./automation-policy";
import { dashboardLink, runUnattended } from "./automation.service";
import { wrapUntrusted } from "./messages";
import { AiError } from "./provider";

const log = logger.child({ module: "ai-investigations" });

/**
 * Alert-triggered investigations.
 *
 * When a rule with "Investigate with AI" fires, the alert is notified as
 * usual and an investigation is queued (one per firing; cooldowns per device
 * and per rule; a bounded queue per team, see automation-policy.ts). The
 * worker's ai_automation timer runs queued ones, a few at a time, through the
 * same read-only agent as the console, as the member who turned the option
 * on. The diagnosis is stored (with its AI session) and sent as a follow-up
 * on the rule's channels, labelled as AI output. Proposed commands are stored
 * like any other proposal and never run on their own.
 *
 * Run-as is the member who switched it on, not whoever owns the rule: the
 * investigation reads with that member's permissions and posts what it found
 * to the team's channels, so it may only ever borrow the identity of someone
 * who chose to lend it. Re-checked at run time: a member who left or lost
 * ai:use is skipped and the reason recorded.
 */

/** A queued investigation older than this is dropped: it would read as current. */
export const MAX_QUEUE_AGE_MS = 15 * 60_000;
export const MAX_PENDING_PER_TEAM = 5;

export class InvestigationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvestigationError";
  }
}

interface InvestigatedRule {
  id: string;
  teamId: string;
  name: string;
  metric: AlertMetric;
  threshold: number;
  aiInvestigate: boolean;
  aiRunAsUserId: string | null;
}

function describeReading(rule: InvestigatedRule, reading: Reading): string {
  const unit = rule.metric === "CPU" || rule.metric === "MEMORY" || rule.metric === "DISK" ? "%" : "";
  const parts = [
    `${METRIC_LABELS[rule.metric]}`,
    unit ? `value ${Math.round(reading.value)}${unit}, threshold ${rule.threshold}${unit}` : null,
    reading.detail ? reading.detail : null,
  ];
  return parts.filter(Boolean).join("; ").slice(0, 2000);
}

function isUniqueViolation(err: unknown): boolean {
  return err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002";
}

/**
 * Called by the alert service right after a firing was notified. Decides
 * whether to queue (see queueDecision) and records skips worth showing.
 */
export async function queueInvestigation(rule: InvestigatedRule, reading: Reading, firedAt: Date): Promise<"queued" | "skipped" | "ignored"> {
  const cooldownMs = env.AI_INVESTIGATION_COOLDOWN_MIN * 60_000;
  const since = new Date(firedAt.getTime() - cooldownMs);
  const notSkipped = { not: AiRunStatus.SKIPPED };
  const [existing, lastDevice, lastRule, pending] = await Promise.all([
    prisma.aiInvestigation.findFirst({ where: { ruleId: rule.id, deviceId: reading.deviceId, firedAt }, select: { id: true } }),
    prisma.aiInvestigation.findFirst({
      where: { teamId: rule.teamId, deviceId: reading.deviceId, status: notSkipped, createdAt: { gte: since } },
      orderBy: { createdAt: "desc" },
      select: { createdAt: true },
    }),
    prisma.aiInvestigation.findFirst({
      where: { ruleId: rule.id, status: notSkipped, createdAt: { gte: since } },
      orderBy: { createdAt: "desc" },
      select: { createdAt: true },
    }),
    prisma.aiInvestigation.count({
      where: { teamId: rule.teamId, status: { in: [AiRunStatus.QUEUED, AiRunStatus.RUNNING] } },
    }),
  ]);

  const decision = queueDecision({
    enabled: rule.aiInvestigate,
    aiConfigured: isAiConfigured,
    alreadyQueued: Boolean(existing),
    lastForDeviceAt: lastDevice?.createdAt ?? null,
    lastForRuleAt: lastRule?.createdAt ?? null,
    pendingForTeam: pending,
    now: firedAt,
    cooldownMs,
    maxPendingPerTeam: MAX_PENDING_PER_TEAM,
  });
  if (!decision.queue && !decision.record) return "ignored";

  try {
    await prisma.aiInvestigation.create({
      data: {
        teamId: rule.teamId,
        ruleId: rule.id,
        deviceId: reading.deviceId,
        ruleName: rule.name,
        deviceName: reading.deviceName,
        metric: rule.metric,
        firedAt,
        detail: describeReading(rule, reading),
        runAsUserId: rule.aiRunAsUserId,
        status: decision.queue ? AiRunStatus.QUEUED : AiRunStatus.SKIPPED,
        reason: decision.queue ? null : decision.reason,
        finishedAt: decision.queue ? null : new Date(),
      },
    });
  } catch (err) {
    // Two evaluations raced on the same firing: the other one won.
    if (isUniqueViolation(err)) return "ignored";
    throw err;
  }
  log.info(decision.queue ? "ai investigation queued" : "ai investigation skipped", {
    rule: rule.name,
    device: reading.deviceName,
    ...(decision.queue ? {} : { reason: decision.reason }),
  });
  return decision.queue ? "queued" : "skipped";
}

function investigationPrompt(row: { ruleName: string; deviceName: string; metric: AlertMetric; firedAt: Date; detail: string }, deviceId: string | null): string {
  // Names and details come from devices and members; the facts block is
  // data, the instructions around it are ours.
  const facts = [
    `alert rule: ${row.ruleName} (${METRIC_LABELS[row.metric]})`,
    `device: ${row.deviceName}${deviceId ? ` (device id ${deviceId})` : " (no longer enrolled)"}`,
    `fired at: ${row.firedAt.toISOString()}`,
    `detail: ${row.detail || "none"}`,
  ].join("\n");
  return [
    "An alert fired and you are investigating it automatically. Nobody is watching this conversation; your answer is sent to the team as an AI diagnosis.",
    wrapUntrusted("ALERT", facts),
    "Find the likely cause with your read-only tools: the device, its metrics, inventory and recent commands, other firing alerts, and any runbook that matches. Then answer in under 250 words: what is happening, the likely cause, how confident you are, and what a person should check or do next. Use propose_command only for commands that would clearly help; none will run unless a person reviews and runs it.",
  ].join("\n\n");
}

async function auditInvestigation(
  row: { id: string; teamId: string; runAsUserId: string | null; ruleName: string; deviceName: string },
  action: AuditAction,
  metadata: Prisma.InputJsonObject,
) {
  await prisma.auditLog.create({
    data: {
      userId: row.runAsUserId,
      teamId: row.teamId,
      action,
      targetType: "ai_investigation",
      targetId: row.id,
      metadata: { rule: row.ruleName, device: row.deviceName, ...metadata },
    },
  });
}

/** Runs one claimed (RUNNING) investigation to completion. Never throws for expected outcomes. */
export async function runInvestigation(id: string): Promise<void> {
  const row = await prisma.aiInvestigation.findUnique({ where: { id } });
  if (!row || row.status !== AiRunStatus.RUNNING) return;

  const finish = (data: Prisma.AiInvestigationUpdateManyMutationInput) =>
    prisma.aiInvestigation.updateMany({
      where: { id, status: AiRunStatus.RUNNING },
      data: { ...data, finishedAt: new Date() },
    });

  const membership = row.runAsUserId
    ? await prisma.teamMember.findFirst({
        where: { userId: row.runAsUserId, teamId: row.teamId },
        select: { role: { select: { permissions: true } } },
      })
    : null;
  const identity = runAsDecision(row.runAsUserId, membership ? { permissions: membership.role.permissions } : null);
  if (!identity.ok) {
    await finish({ status: AiRunStatus.SKIPPED, reason: identity.message });
    await auditInvestigation(row, AuditAction.AI_INVESTIGATION_SKIPPED, { reason: identity.reason });
    log.warn("ai investigation skipped", { id, reason: identity.reason });
    return;
  }

  const device = row.deviceId
    ? await prisma.device.findFirst({ where: { id: row.deviceId, teamId: row.teamId }, select: { deviceId: true } })
    : null;

  let actor;
  try {
    actor = await loadAgentActor(row.runAsUserId!, row.teamId);
  } catch (err) {
    if (!(err instanceof AiError)) throw err;
    await finish({ status: AiRunStatus.SKIPPED, reason: err.message });
    await auditInvestigation(row, AuditAction.AI_INVESTIGATION_SKIPPED, { reason: "left_team" });
    return;
  }

  const result = await runUnattended({
    actor,
    message: investigationPrompt(row, device?.deviceId ?? null),
    title: `Alert: ${row.ruleName} on ${row.deviceName}`,
    channel: "alert",
    deviceIds: device ? [device.deviceId] : [],
  });

  const status =
    result.status === "succeeded" ? AiRunStatus.SUCCEEDED : result.status === "skipped" ? AiRunStatus.SKIPPED : AiRunStatus.FAILED;
  await finish({
    status,
    reason: result.reason?.slice(0, 500) ?? null,
    sessionId: result.sessionId,
    diagnosis: result.text.slice(0, 20_000),
    proposals: result.proposals.length,
    promptTokens: result.promptTokens,
    completionTokens: result.completionTokens,
  });

  if (status === AiRunStatus.SKIPPED) {
    await auditInvestigation(row, AuditAction.AI_INVESTIGATION_SKIPPED, { reason: result.reasonCode ?? "skipped" });
    return;
  }
  await auditInvestigation(row, AuditAction.AI_INVESTIGATION_RUN, {
    status: status.toLowerCase(),
    proposals: result.proposals.length,
    ...(result.sessionId ? { sessionId: result.sessionId } : {}),
  });
  if (status !== AiRunStatus.SUCCEEDED) return;

  const rule = row.ruleId
    ? await prisma.alertRule.findUnique({ where: { id: row.ruleId }, select: { webhookUrl: true } })
    : null;
  const sent = await sendTeamNotification(row.teamId, {
    webhookUrl: rule?.webhookUrl ?? null,
    text: formatAiNotification({
      heading: `AI diagnosis for "${row.ruleName}" on ${row.deviceName}`,
      body: result.text,
      proposals: result.proposals.map((p) => p.command),
      link: dashboardLink(`/dashboard/alerts#investigation-${row.id}`),
    }),
    structured: {
      type: "ai_investigation",
      aiGenerated: true,
      investigationId: row.id,
      rule: row.ruleName,
      device: row.deviceName,
      firedAt: row.firedAt.toISOString(),
      proposedCommands: result.proposals.length,
    },
  });
  if (sent.webhook || sent.telegram) {
    await prisma.aiInvestigation.update({ where: { id }, data: { delivered: true } });
  }
}

/** Turns AI investigation on (as the caller) or off for a rule. */
export async function setRuleInvestigation(
  actor: { userId: string; teamId: string; permissions: ReadonlySet<Permission> },
  ruleId: string,
  enabled: boolean,
) {
  const rule = await prisma.alertRule.findFirst({ where: { id: ruleId, teamId: actor.teamId } });
  if (!rule) throw new InvestigationError("Rule not found");
  if (enabled && !(actor.permissions.has("ai:automate") && actor.permissions.has("ai:use"))) {
    throw new InvestigationError("Turning on AI investigation needs the Automate the assistant and Use the AI console permissions");
  }
  await prisma.alertRule.update({
    where: { id: rule.id },
    data: { aiInvestigate: enabled, aiRunAsUserId: enabled ? actor.userId : null },
  });
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.ALERT_RULE_UPDATED,
      targetType: "alert_rule",
      targetId: rule.id,
      metadata: { name: rule.name, aiInvestigate: enabled },
    },
  });
}

export async function listInvestigations(teamId: string, limit = 30) {
  return prisma.aiInvestigation.findMany({
    where: { teamId },
    orderBy: { createdAt: "desc" },
    take: limit,
  });
}
