import "server-only";
import { Prisma } from "@/generated/prisma/client";
import {
  AuditAction,
  ComplianceScope,
  ComplianceSeverity,
  ComplianceStatus,
} from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import type { Facts } from "@/lib/protocol";
import {
  describeRule,
  parseRuleConfig,
  severitiesAtLeast,
  type RuleConfig,
} from "@/lib/compliance";
import {
  evaluate,
  type Evaluation,
  type FactsSnapshot,
  type IntegritySnapshotLite,
} from "./evaluate";
import { fail2banFrom, firewallFrom } from "@/server/modules/firewall/firewall-facts";

const log = logger.child({ module: "compliance" });

/** Transitions are the drift timeline; older history is pruned by the sweep. */
const TRANSITION_RETENTION_MS = 180 * 24 * 60 * 60_000;

export class ComplianceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ComplianceError";
  }
}

// ── Rules ────────────────────────────────────────────────────────────────────

export interface ComplianceRuleInput {
  name: string;
  severity: ComplianceSeverity;
  /** Null means every device in the team. */
  groupId: string | null;
  config: RuleConfig;
}

type RuleRow = {
  id: string;
  teamId: string;
  name: string;
  type: string;
  config: Prisma.JsonValue;
  enabled: boolean;
  scope: ComplianceScope;
  groupId: string | null;
};

const RULE_SELECT = {
  id: true,
  teamId: true,
  name: true,
  type: true,
  config: true,
  enabled: true,
  scope: true,
  groupId: true,
} as const;

export function listRules(teamId: string) {
  return prisma.complianceRule.findMany({
    where: { teamId },
    orderBy: [{ enabled: "desc" }, { name: "asc" }],
    include: { group: { select: { id: true, name: true } } },
  });
}

async function assertGroupInTeam(teamId: string, groupId: string | null) {
  if (!groupId) return;
  const group = await prisma.deviceGroup.findFirst({
    where: { id: groupId, teamId },
    select: { id: true },
  });
  if (!group) throw new ComplianceError("Group not found");
}

/** JSON with sorted keys: jsonb does not preserve the order it was given. */
function stableJson(value: unknown): string {
  return JSON.stringify(value, (_k, v) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a.localeCompare(b)))
      : v,
  );
}

function ruleData(input: ComplianceRuleInput) {
  const { type, ...config } = input.config;
  return {
    name: input.name.trim(),
    type,
    config: config as Prisma.InputJsonValue,
    severity: input.severity,
    scope: input.groupId ? ComplianceScope.GROUP : ComplianceScope.ALL,
    groupId: input.groupId,
  };
}

export async function createRule(
  userId: string,
  teamId: string,
  input: ComplianceRuleInput,
) {
  await assertGroupInTeam(teamId, input.groupId);
  const rule = await prisma.complianceRule.create({
    data: { teamId, createdById: userId, ...ruleData(input) },
  });
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.COMPLIANCE_RULE_CREATED,
      targetType: "compliance_rule",
      targetId: rule.id,
      metadata: {
        name: rule.name,
        rule: describeRule(input.config),
        severity: rule.severity,
      },
    },
  });
  await evaluateRule(rule.id);
  return rule;
}

export async function updateRule(
  userId: string,
  teamId: string,
  ruleId: string,
  input: ComplianceRuleInput,
) {
  const existing = await prisma.complianceRule.findFirst({
    where: { id: ruleId, teamId },
    select: { id: true, type: true, config: true },
  });
  if (!existing) throw new ComplianceError("Rule not found");
  await assertGroupInTeam(teamId, input.groupId);

  const data = ruleData(input);
  // A different question has a different history: results of the old check
  // would otherwise carry their `since` over to the new one. Renaming or
  // re-grading a rule keeps it.
  if (
    existing.type !== data.type ||
    stableJson(existing.config) !== stableJson(data.config)
  ) {
    await prisma.complianceResult.deleteMany({ where: { ruleId } });
  }
  const rule = await prisma.complianceRule.update({
    where: { id: ruleId },
    data,
  });
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.COMPLIANCE_RULE_UPDATED,
      targetType: "compliance_rule",
      targetId: rule.id,
      metadata: {
        name: rule.name,
        rule: describeRule(input.config),
        severity: rule.severity,
      },
    },
  });
  await evaluateRule(rule.id);
  return rule;
}

export async function setRuleEnabled(
  userId: string,
  teamId: string,
  ruleId: string,
  enabled: boolean,
) {
  const rule = await prisma.complianceRule.findFirst({
    where: { id: ruleId, teamId },
    select: { id: true, name: true },
  });
  if (!rule) throw new ComplianceError("Rule not found");
  await prisma.complianceRule.update({ where: { id: ruleId }, data: { enabled } });
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.COMPLIANCE_RULE_UPDATED,
      targetType: "compliance_rule",
      targetId: ruleId,
      metadata: { name: rule.name, enabled },
    },
  });
  // Disabling clears current results (the transition history stays), so a
  // disabled rule never counts towards alerts or the fleet summary.
  await evaluateRule(ruleId);
}

export async function deleteRule(userId: string, teamId: string, ruleId: string) {
  const rule = await prisma.complianceRule.findFirst({
    where: { id: ruleId, teamId },
    select: { id: true, name: true },
  });
  if (!rule) throw new ComplianceError("Rule not found");
  await prisma.complianceRule.delete({ where: { id: ruleId } });
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.COMPLIANCE_RULE_DELETED,
      targetType: "compliance_rule",
      targetId: ruleId,
      metadata: { name: rule.name },
    },
  });
}

// ── Evaluation ───────────────────────────────────────────────────────────────

function inScope(rule: RuleRow, device: { groupId: string | null }): boolean {
  if (rule.scope === ComplianceScope.ALL) return true;
  // A GROUP rule whose group was deleted matches nothing.
  return rule.groupId !== null && rule.groupId === device.groupId;
}

function evaluateRow(
  rule: RuleRow,
  facts: FactsSnapshot | null,
  now: Date,
  integrity?: IntegritySnapshotLite | null,
): Evaluation {
  const config = parseRuleConfig(rule.type, rule.config);
  if (!config) {
    return { status: "UNKNOWN", detail: "This rule's configuration is no longer valid" };
  }
  return evaluate(config, facts, now, integrity);
}

/** Integrity state per device, read only when some rule needs it. */
async function loadIntegrity(
  rules: RuleRow[],
  deviceIds: string[],
): Promise<Map<string, IntegritySnapshotLite>> {
  if (!rules.some((r) => r.type === "agent_integrity") || deviceIds.length === 0) {
    return new Map();
  }
  const rows = await prisma.deviceIntegrity.findMany({
    where: { deviceId: { in: deviceIds } },
    select: { deviceId: true, state: true, reasons: true, binaryVerdict: true },
  });
  return new Map(
    rows.map((r) => [r.deviceId, { state: r.state, reasons: r.reasons, binaryVerdict: r.binaryVerdict }]),
  );
}

function jsonArray<T>(value: Prisma.JsonValue | undefined): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

type FactsRow = {
  packageManager: string | null;
  packagesTotal: number;
  packages: Prisma.JsonValue;
  updates: Prisma.JsonValue;
  services: Prisma.JsonValue;
  listeners: Prisma.JsonValue;
  firewall: Prisma.JsonValue | null;
  fail2ban: Prisma.JsonValue | null;
  errors: Prisma.JsonValue | null;
  truncated: boolean;
  collectedAt: Date | null;
};

const FACTS_SELECT = {
  packageManager: true,
  packagesTotal: true,
  packages: true,
  updates: true,
  services: true,
  listeners: true,
  firewall: true,
  fail2ban: true,
  errors: true,
  truncated: true,
  collectedAt: true,
} as const;

function snapshotFromRow(row: FactsRow | null): FactsSnapshot | null {
  if (!row) return null;
  return {
    packageManager: row.packageManager,
    packagesTotal: row.packagesTotal,
    packages: jsonArray(row.packages),
    updates: jsonArray(row.updates),
    services: jsonArray(row.services),
    listeners: jsonArray(row.listeners),
    firewall: firewallFrom(row.firewall),
    fail2ban: fail2banFrom(row.fail2ban),
    errors:
      row.errors && typeof row.errors === "object" && !Array.isArray(row.errors)
        ? (row.errors as Record<string, string>)
        : null,
    truncated: row.truncated,
    collectedAt: row.collectedAt,
  };
}

interface Outcome extends Evaluation {
  ruleId: string;
  deviceId: string;
}

const key = (ruleId: string, deviceId: string) => `${ruleId}:${deviceId}`;

/**
 * Writes outcomes, recording a transition whenever a status changes.
 *
 * The status change is a conditional update on the previous status, so if the
 * worker and a dashboard request evaluate the same pair at once, only one of
 * them records the transition.
 */
async function persist(outcomes: Outcome[], now: Date) {
  if (outcomes.length === 0) return;
  const existing = await prisma.complianceResult.findMany({
    where: {
      ruleId: { in: [...new Set(outcomes.map((o) => o.ruleId))] },
      deviceId: { in: [...new Set(outcomes.map((o) => o.deviceId))] },
    },
    select: { id: true, ruleId: true, deviceId: true, status: true, detail: true },
  });
  const byKey = new Map(existing.map((r) => [key(r.ruleId, r.deviceId), r]));
  const unchanged: string[] = [];

  for (const o of outcomes) {
    const status = o.status as ComplianceStatus;
    const detail = o.detail.slice(0, 1000);
    const prev = byKey.get(key(o.ruleId, o.deviceId));

    if (!prev) {
      try {
        await prisma.complianceResult.create({
          data: {
            ruleId: o.ruleId,
            deviceId: o.deviceId,
            status,
            detail,
            since: now,
            evaluatedAt: now,
          },
        });
      } catch (err) {
        // Another evaluator created it first; its transition stands.
        if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") continue;
        throw err;
      }
      await prisma.complianceTransition.create({
        data: { ruleId: o.ruleId, deviceId: o.deviceId, fromStatus: null, toStatus: status, detail, at: now },
      });
      continue;
    }

    if (prev.status === status) {
      if (prev.detail === detail) unchanged.push(prev.id);
      else {
        await prisma.complianceResult.update({
          where: { id: prev.id },
          data: { detail, evaluatedAt: now },
        });
      }
      continue;
    }

    const { count } = await prisma.complianceResult.updateMany({
      where: { id: prev.id, status: prev.status },
      data: { status, detail, since: now, evaluatedAt: now },
    });
    if (count > 0) {
      await prisma.complianceTransition.create({
        data: { ruleId: o.ruleId, deviceId: o.deviceId, fromStatus: prev.status, toStatus: status, detail, at: now },
      });
    }
  }

  if (unchanged.length) {
    await prisma.complianceResult.updateMany({
      where: { id: { in: unchanged } },
      data: { evaluatedAt: now },
    });
  }
}

/**
 * Re-evaluates every applicable rule on one device. `facts` may be passed in
 * when the caller has just received them, which saves re-reading the row.
 */
export async function evaluateDevice(
  deviceId: string,
  facts?: FactsSnapshot | null,
  now: Date = new Date(),
) {
  const device = await prisma.device.findUnique({
    where: { id: deviceId },
    select: { id: true, teamId: true, groupId: true },
  });
  if (!device) return;

  const rules = (
    await prisma.complianceRule.findMany({
      where: { teamId: device.teamId, enabled: true },
      select: RULE_SELECT,
    })
  ).filter((r) => inScope(r, device));

  // The device may have moved out of a rule's group since the last run.
  await prisma.complianceResult.deleteMany({
    where: { deviceId: device.id, ruleId: { notIn: rules.map((r) => r.id) } },
  });
  if (rules.length === 0) return;

  const snapshot =
    facts !== undefined
      ? facts
      : snapshotFromRow(
          await prisma.deviceFacts.findUnique({
            where: { deviceId: device.id },
            select: FACTS_SELECT,
          }),
        );

  const integrity = (await loadIntegrity(rules, [device.id])).get(device.id) ?? null;
  await persist(
    rules.map((r) => ({
      ruleId: r.id,
      deviceId: device.id,
      ...evaluateRow(r, snapshot, now, integrity),
    })),
    now,
  );
}

/** Builds a snapshot from a collection the worker has just received. */
export function snapshotFromReport(facts: Facts, collectedAt: Date): FactsSnapshot {
  return {
    packageManager: facts.package_manager ?? null,
    packagesTotal: facts.packages_total,
    packages: facts.packages,
    updates: facts.updates,
    services: facts.services,
    listeners: facts.listeners,
    firewall: facts.firewall ?? null,
    fail2ban: facts.fail2ban ?? null,
    errors: facts.errors && Object.keys(facts.errors).length ? facts.errors : null,
    truncated: facts.truncated ?? false,
    collectedAt,
  };
}

/** Hook for storeFacts: never throws, so inventory storage cannot fail here. */
export async function evaluateDeviceOnFacts(
  deviceId: string,
  facts: Facts,
  collectedAt: Date,
) {
  try {
    await evaluateDevice(deviceId, snapshotFromReport(facts, collectedAt), collectedAt);
  } catch (err) {
    log.warn("compliance evaluation failed", { deviceId, error: String(err) });
  }
}

/** Re-evaluates one rule across the team, after it is created or changed. */
export async function evaluateRule(ruleId: string, now: Date = new Date()) {
  const rule = await prisma.complianceRule.findUnique({
    where: { id: ruleId },
    select: RULE_SELECT,
  });
  if (!rule) return;
  if (!rule.enabled) {
    await prisma.complianceResult.deleteMany({ where: { ruleId } });
    return;
  }

  const devices = await prisma.device.findMany({
    where: { teamId: rule.teamId },
    select: { id: true, groupId: true },
  });
  const targets = devices.filter((d) => inScope(rule, d));
  await prisma.complianceResult.deleteMany({
    where: { ruleId, deviceId: { notIn: targets.map((d) => d.id) } },
  });

  // In pages, so a large fleet's package lists are not all held at once.
  const PAGE = 50;
  for (let i = 0; i < targets.length; i += PAGE) {
    const page = targets.slice(i, i + PAGE);
    const facts = await prisma.deviceFacts.findMany({
      where: { deviceId: { in: page.map((d) => d.id) } },
      select: { deviceId: true, ...FACTS_SELECT },
    });
    const byDevice = new Map(facts.map((f) => [f.deviceId, f]));
    const integrity = await loadIntegrity([rule], page.map((d) => d.id));
    await persist(
      page.map((d) => ({
        ruleId,
        deviceId: d.id,
        ...evaluateRow(
          rule,
          snapshotFromRow(byDevice.get(d.id) ?? null),
          now,
          integrity.get(d.id) ?? null,
        ),
      })),
      now,
    );
  }
}

/**
 * Periodic pass in the worker for what no event announces:
 *
 *  - freshness rules change outcome with the clock, not with new facts;
 *  - a device that changed group needs results added or removed;
 *  - a newly enrolled device has no results until its first collection.
 *
 * Only freshness is re-evaluated everywhere, and it needs no inventory
 * columns, so the sweep stays cheap on a large fleet.
 */
export async function sweepCompliance(now: Date = new Date()) {
  const rules = await prisma.complianceRule.findMany({
    where: { enabled: true },
    select: RULE_SELECT,
  });
  const byTeam = new Map<string, RuleRow[]>();
  for (const r of rules) byTeam.set(r.teamId, [...(byTeam.get(r.teamId) ?? []), r]);

  for (const [teamId, teamRules] of byTeam) {
    const devices = await prisma.device.findMany({
      where: { teamId },
      select: { id: true, groupId: true, facts: { select: { collectedAt: true } } },
    });
    const results = await prisma.complianceResult.findMany({
      where: { rule: { teamId } },
      select: { id: true, ruleId: true, deviceId: true },
    });
    const ruleById = new Map(teamRules.map((r) => [r.id, r]));
    const deviceById = new Map(devices.map((d) => [d.id, d]));
    const have = new Set(results.map((r) => key(r.ruleId, r.deviceId)));

    const outOfScope = results.filter((r) => {
      const rule = ruleById.get(r.ruleId);
      const device = deviceById.get(r.deviceId);
      return !rule || !device || !inScope(rule, device);
    });
    if (outOfScope.length) {
      await prisma.complianceResult.deleteMany({
        where: { id: { in: outOfScope.map((r) => r.id) } },
      });
    }

    const needFull = new Set<string>();
    const freshness: Outcome[] = [];
    for (const device of devices) {
      for (const rule of teamRules) {
        if (!inScope(rule, device)) continue;
        if (!have.has(key(rule.id, device.id))) needFull.add(device.id);
        else if (rule.type === "facts_fresh") {
          // Freshness reads only collectedAt; the rest of the snapshot is moot.
          const snapshot: FactsSnapshot | null = device.facts
            ? {
                packageManager: null,
                packagesTotal: 0,
                packages: [],
                updates: [],
                services: [],
                listeners: [],
                errors: null,
                truncated: false,
                collectedAt: device.facts.collectedAt,
              }
            : null;
          freshness.push({ ruleId: rule.id, deviceId: device.id, ...evaluateRow(rule, snapshot, now) });
        }
      }
    }

    await persist(freshness.filter((o) => !needFull.has(o.deviceId)), now);
    for (const deviceId of needFull) {
      await evaluateDevice(deviceId, undefined, now).catch((err) =>
        log.warn("compliance evaluation failed", { deviceId, error: String(err) }),
      );
    }
  }

  // Results of disabled rules are cleared when they are disabled; this only
  // catches anything left behind by an interrupted request.
  await prisma.complianceResult.deleteMany({ where: { rule: { enabled: false } } });
  await prisma.complianceTransition.deleteMany({
    where: { at: { lt: new Date(now.getTime() - TRANSITION_RETENTION_MS) } },
  });
}

// ── Queries ──────────────────────────────────────────────────────────────────

/**
 * Failing checks per device for the alert evaluator: device id → names of
 * enabled rules of at least `minRank` severity that the device currently fails.
 */
export async function failingChecksByDevice(
  teamId: string,
  minRank: number,
): Promise<Map<string, string[]>> {
  const rows = await prisma.complianceResult.findMany({
    where: {
      status: ComplianceStatus.FAIL,
      rule: {
        teamId,
        enabled: true,
        severity: { in: severitiesAtLeast(minRank) as ComplianceSeverity[] },
      },
    },
    select: { deviceId: true, rule: { select: { name: true } } },
    orderBy: { rule: { name: "asc" } },
  });
  const map = new Map<string, string[]>();
  for (const r of rows) map.set(r.deviceId, [...(map.get(r.deviceId) ?? []), r.rule.name]);
  return map;
}

/** Everything the fleet view needs, scoped to one team. */
export async function getOverview(teamId: string) {
  const [rules, devices, results, groups] = await Promise.all([
    listRules(teamId),
    prisma.device.findMany({
      where: { teamId },
      select: { id: true, deviceId: true, name: true, status: true, groupId: true },
      orderBy: { name: "asc" },
    }),
    prisma.complianceResult.findMany({
      where: { rule: { teamId } },
      select: {
        ruleId: true,
        deviceId: true,
        status: true,
        detail: true,
        since: true,
        evaluatedAt: true,
      },
    }),
    prisma.deviceGroup.findMany({
      where: { teamId },
      select: { id: true, name: true },
      orderBy: { name: "asc" },
    }),
  ]);
  return { rules, devices, results, groups };
}

/** Results and recent transitions for one device, already resolved in-team. */
export async function getDeviceCompliance(teamId: string, deviceId: string) {
  const [results, transitions] = await Promise.all([
    prisma.complianceResult.findMany({
      where: { deviceId, rule: { teamId } },
      include: {
        rule: { select: { id: true, name: true, type: true, config: true, severity: true } },
      },
    }),
    prisma.complianceTransition.findMany({
      where: { deviceId, rule: { teamId } },
      orderBy: { at: "desc" },
      take: 25,
      include: { rule: { select: { name: true, severity: true } } },
    }),
  ]);
  return { results, transitions };
}
