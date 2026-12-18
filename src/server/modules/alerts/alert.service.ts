import "server-only";
import {
  AlertMetric,
  AlertState,
  AuditAction,
  DeviceStatus,
} from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import {
  BlockedUrlError,
  assertPublicUrl,
  safeFetch,
} from "@/server/infrastructure/net/safe-fetch";
import { prisma } from "@/server/infrastructure/db/prisma";
import { open as openSealed, seal } from "@/server/infrastructure/crypto/secret-box";
import { logger } from "@/server/infrastructure/logger/logger";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { failingChecksByDevice } from "@/server/modules/compliance/compliance.service";
import { integrityByDevice } from "@/server/modules/devices/integrity.service";
import { SEVERITY_LABELS, COMPLIANCE_SEVERITIES } from "@/lib/compliance";
import { MaintenanceLookup, recordSuppression } from "@/server/modules/maintenance/maintenance.service";

const log = logger.child({ module: "alerts" });

export class AlertError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AlertError";
  }
}

export const METRIC_LABELS: Record<AlertMetric, string> = {
  CPU: "CPU usage",
  MEMORY: "Memory usage",
  DISK: "Disk usage",
  OFFLINE: "Device offline",
  COMPLIANCE: "Compliance violation",
  TAMPER: "Agent tamper suspected",
  NEW_DEVICE_IP: "Device connected from a new address",
  DEVICE_IP_BLOCKED: "Device connection refused by address",
  VULNERABILITY: "New vulnerability found",
  SSH_KEY_ADDED: "SSH key added to an account",
  SUDO_GRANTED: "Sudo granted",
  LOCAL_USER_ADDED: "Local login account created",
};

/**
 * Rules on events rather than on a measured value: they fire when the event
 * happens (see fireDeviceEventAlert), never resolve, and ignore threshold and
 * forMinutes. The periodic evaluation skips them.
 */
export const EVENT_METRICS: readonly AlertMetric[] = [
  AlertMetric.NEW_DEVICE_IP,
  AlertMetric.DEVICE_IP_BLOCKED,
  AlertMetric.VULNERABILITY,
  AlertMetric.SSH_KEY_ADDED,
  AlertMetric.SUDO_GRANTED,
  AlertMetric.LOCAL_USER_ADDED,
];

export function listRules(teamId: string) {
  return prisma.alertRule.findMany({
    where: { teamId },
    orderBy: [{ enabled: "desc" }, { name: "asc" }],
    include: {
      states: {
        where: { state: AlertState.FIRING },
        include: { device: { select: { name: true, deviceId: true } } },
      },
    },
  });
}

export interface RuleInput {
  name: string;
  metric: AlertMetric;
  threshold: number;
  forMinutes: number;
  webhookUrl?: string | null;
}

export async function createRule(
  userId: string,
  teamId: string,
  input: RuleInput,
) {
  const name = input.name.trim();
  if (!name) throw new AlertError("Name is required");
  if (input.metric === AlertMetric.COMPLIANCE) {
    // The threshold is the minimum severity rank: 1 info, 2 warning, 3 critical.
    if (![1, 2, 3].includes(input.threshold)) {
      throw new AlertError("Choose a minimum severity");
    }
  } else if (input.metric === AlertMetric.VULNERABILITY) {
    // Minimum advisory severity: 1 low, 2 medium, 3 high, 4 critical.
    if (![1, 2, 3, 4].includes(input.threshold)) {
      throw new AlertError("Choose a minimum severity");
    }
  } else if (
    input.metric !== AlertMetric.OFFLINE &&
    input.metric !== AlertMetric.TAMPER &&
    !EVENT_METRICS.includes(input.metric)
  ) {
    if (input.threshold <= 0 || input.threshold > 100) {
      throw new AlertError("Threshold must be between 1 and 100 percent");
    }
  }
  if (input.webhookUrl) {
    try {
      await assertPublicUrl(input.webhookUrl);
    } catch (err) {
      throw new AlertError(
        err instanceof BlockedUrlError
          ? err.message
          : "That webhook URL could not be validated",
      );
    }
  }

  const rule = await prisma.alertRule.create({
    data: {
      teamId,
      userId,
      name,
      metric: input.metric,
      threshold: input.threshold,
      forMinutes: input.forMinutes,
      webhookUrl: input.webhookUrl?.trim() || null,
    },
  });

  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.ALERT_RULE_CREATED,
      targetType: "alert_rule",
      targetId: rule.id,
      metadata: { name, metric: input.metric, threshold: input.threshold },
    },
  });
  return rule;
}

export async function setRuleEnabled(
  userId: string,
  teamId: string,
  ruleId: string,
  enabled: boolean,
) {
  const rule = await prisma.alertRule.findFirst({
    where: { id: ruleId, teamId },
  });
  if (!rule) throw new AlertError("Rule not found");

  const updated = await prisma.alertRule.update({
    where: { id: ruleId },
    data: { enabled },
  });
  // Disabling clears state, so re-enabling starts from a clean slate rather
  // than immediately resolving alerts nobody saw fire.
  if (!enabled) {
    await prisma.alertRuleState.deleteMany({ where: { ruleId } });
  }
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.ALERT_RULE_UPDATED,
      targetType: "alert_rule",
      targetId: ruleId,
      metadata: { name: rule.name, enabled },
    },
  });
  return updated;
}

export async function deleteRule(
  userId: string,
  teamId: string,
  ruleId: string,
) {
  const rule = await prisma.alertRule.findFirst({
    where: { id: ruleId, teamId },
  });
  if (!rule) throw new AlertError("Rule not found");
  await prisma.alertRule.delete({ where: { id: ruleId } });
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.ALERT_RULE_DELETED,
      targetType: "alert_rule",
      targetId: ruleId,
      metadata: { name: rule.name },
    },
  });
}

/**
 * The alert channel's Telegram bot token is sealed at rest like the gateway's
 * (secret-box.ts), under its own purpose. Rows written before that hold the
 * token in clear; a clear token always starts with the bot's numeric id, a
 * sealed one with "v1:", so the two never look alike.
 */
const ALERT_BOT_TOKEN_PURPOSE = "alert-telegram-bot-token";

function isSealed(stored: string): boolean {
  return stored.startsWith("v1:");
}

export function sealAlertBotToken(token: string): string {
  return seal(token, ALERT_BOT_TOKEN_PURPOSE);
}

/** Opens a stored token; a legacy clear one is returned as it is. */
export function openAlertBotToken(stored: string): string {
  return isSealed(stored) ? openSealed(stored, ALERT_BOT_TOKEN_PURPOSE) : stored;
}

/**
 * Re-seals alert bot tokens still stored in clear. Idempotent; the worker runs
 * it at start and `pnpm secrets:seal` runs it on demand. Needs AUTH_SECRET,
 * which is why this is app code and not a SQL migration.
 */
export async function sealLegacyAlertBotTokens(): Promise<number> {
  const rows = await prisma.team.findMany({
    where: { telegramBotToken: { not: null }, NOT: { telegramBotToken: { startsWith: "v1:" } } },
    select: { id: true, telegramBotToken: true },
  });
  let sealed = 0;
  for (const row of rows) {
    const clear = row.telegramBotToken!;
    // Conditional on the old value, so a token changed meanwhile is kept.
    const res = await prisma.team.updateMany({
      where: { id: row.id, telegramBotToken: clear },
      data: { telegramBotToken: sealAlertBotToken(clear) },
    });
    sealed += res.count;
  }
  if (sealed) log.info("sealed legacy alert bot tokens", { count: sealed });
  return sealed;
}

export interface NotificationSettings {
  webhookUrl?: string | null;
  telegramBotToken?: string | null;
  telegramChatId?: string | null;
}

export async function setNotificationSettings(
  userId: string,
  teamId: string,
  input: NotificationSettings,
) {
  if (input.webhookUrl) {
    try {
      await assertPublicUrl(input.webhookUrl);
    } catch (err) {
      throw new AlertError(
        err instanceof BlockedUrlError
          ? err.message
          : "That webhook URL could not be validated",
      );
    }
  }
  if (input.telegramBotToken && !/^\d+:[\w-]{20,}$/.test(input.telegramBotToken)) {
    throw new AlertError(
      "That does not look like a Telegram bot token (expected 123456:ABC-…)",
    );
  }
  if (input.telegramBotToken && !input.telegramChatId) {
    throw new AlertError("A Telegram chat ID is required alongside the token");
  }

  await prisma.team.update({
    where: { id: teamId },
    data: {
      webhookUrl: input.webhookUrl ?? null,
      // An empty token means "leave it as it is": the UI never renders the
      // stored value back, so submitting the form must not wipe it.
      ...(input.telegramBotToken
        ? { telegramBotToken: sealAlertBotToken(input.telegramBotToken) }
        : {}),
      telegramChatId: input.telegramChatId ?? null,
    },
  });

  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.TEAM_SETTINGS_UPDATED,
      targetType: "team",
      targetId: teamId,
      metadata: {
        webhook: input.webhookUrl ? "set" : "cleared",
        telegram: input.telegramChatId ? "set" : "cleared",
      },
    },
  });
}

export async function clearTelegram(userId: string, teamId: string) {
  await prisma.team.update({
    where: { id: teamId },
    data: { telegramBotToken: null, telegramChatId: null },
  });
  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.TEAM_SETTINGS_UPDATED,
      targetType: "team",
      targetId: teamId,
      metadata: { telegram: "cleared" },
    },
  });
}

/**
 * Sends a Telegram message.
 *
 * Plain text rather than Markdown or HTML on purpose: device names and metric
 * values are interpolated, and Telegram rejects the whole message on a single
 * unescaped entity — an alert that fails to arrive because a hostname
 * contained an underscore is worse than an unformatted one.
 */
async function sendTelegram(
  storedToken: string,
  chatId: string,
  text: string,
): Promise<{ ok: boolean; error?: string }> {
  let token: string;
  try {
    token = openAlertBotToken(storedToken);
  } catch {
    // Sealed under another AUTH_SECRET (rotated) or tampered with.
    return { ok: false, error: "the stored bot token cannot be decrypted; enter it again" };
  }
  try {
    const response = await fetch(
      `${env.TELEGRAM_API_BASE.replace(/\/$/, "")}/bot${token}/sendMessage`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(8000),
        body: JSON.stringify({
          chat_id: chatId,
          text,
          disable_web_page_preview: true,
        }),
      },
    );
    if (response.ok) return { ok: true };
    const body = (await response.json().catch(() => ({}))) as {
      description?: string;
    };
    return {
      ok: false,
      // Telegram's description is safe to surface; the token is only ever in
      // the URL, never the body.
      error: body.description ?? `HTTP ${response.status}`,
    };
  } catch (err) {
    return { ok: false, error: String(err).replaceAll(token, "***") };
  }
}

/** Sends a sample alert, so a misconfigured chat id is caught at setup. */
export async function sendTestNotification(
  teamId: string,
): Promise<{ webhook?: string; telegram?: string }> {
  const team = await prisma.team.findUniqueOrThrow({
    where: { id: teamId },
    select: {
      name: true,
      webhookUrl: true,
      telegramBotToken: true,
      telegramChatId: true,
    },
  });
  const text = `🔔 Zenstier test alert from "${team.name}". If you can read this, notifications are working.`;
  const result: { webhook?: string; telegram?: string } = {};

  if (team.webhookUrl) {
    try {
      const r = await safeFetch(team.webhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, content: text }),
      });
      // Deliberately coarse: returning the exact status of an arbitrary URL
      // would make this a service scanner for the host's own network.
      result.webhook = r.ok
        ? "delivered"
        : r.status >= 300 && r.status < 400
          ? "the endpoint redirected; redirects are not followed"
          : "the endpoint rejected it";
    } catch (err) {
      result.webhook =
        err instanceof BlockedUrlError ? err.message : "delivery failed";
    }
  }

  if (team.telegramBotToken && team.telegramChatId) {
    const r = await sendTelegram(
      team.telegramBotToken,
      team.telegramChatId,
      text,
    );
    result.telegram = r.ok ? "delivered" : `failed: ${r.error}`;
  }

  return result;
}

// ── Event alerts ────────────────────────────────────────────────────────────

/** One notification per rule, device and key (the address) in this window. */
const EVENT_ALERT_WINDOW_MS = 60 * 60_000;

/**
 * Fires every enabled rule of an event metric in the team, at most once per
 * rule, device and dedupe key per hour, so a device flapping between two
 * networks or a script hammering the broker pages once. Fails quiet when
 * Redis is down (the rate limiter answers "wait"): a missed notification is
 * better than a flood. Returns how many rules fired.
 *
 * A device inside a maintenance window that suppresses alerts fires nothing
 * (and queues no investigation): each rule records the held-back event
 * instead, without consuming its hourly dedupe slot. This is the one path
 * every event metric goes through, so new metrics are covered too.
 */
export async function fireDeviceEventAlert(input: {
  teamId: string;
  metric: AlertMetric;
  device: { id: string; name: string };
  /** Sentence after the rule name, e.g. "web-01 connected from 198.51.100.7". */
  detail: string;
  dedupeKey: string;
  metadata?: Record<string, string | number | boolean | null>;
  at?: Date;
  /**
   * Per-rule detail, for events a rule's threshold filters (VULNERABILITY):
   * returns the sentence for this rule, or null when nothing reaches it.
   */
  detailFor?: (rule: { threshold: number }) => string | null;
}): Promise<number> {
  const rules = await prisma.alertRule.findMany({
    where: { teamId: input.teamId, metric: input.metric, enabled: true },
  });
  const now = input.at ?? new Date();
  if (rules.length > 0) {
    const device = await prisma.device.findFirst({
      where: { id: input.device.id, teamId: input.teamId },
      select: { id: true, groupId: true },
    });
    const held = device ? await new MaintenanceLookup(now).suppressing(input.teamId, device) : null;
    if (held) {
      for (const rule of rules) {
        await recordSuppression({
          teamId: input.teamId,
          window: held.window,
          rule,
          device: input.device,
          detail: input.detail,
          newFiring: true,
          at: now,
        });
      }
      return 0;
    }
  }
  let fired = 0;
  for (const rule of rules) {
    const detail = input.detailFor ? input.detailFor(rule) : input.detail;
    if (detail === null) continue;
    const key = `alert:event:${rule.id}:${input.device.id}:${input.dedupeKey}`;
    if ((await consumeRateLimit(key, 1, EVENT_ALERT_WINDOW_MS)) > 0) continue;
    fired++;
    log.warn("event alert fired", { rule: rule.name, device: input.device.name, metric: rule.metric });
    await prisma.auditLog.create({
      data: {
        userId: rule.userId,
        teamId: rule.teamId,
        action: AuditAction.ALERT_FIRED,
        targetType: "alert_rule",
        targetId: rule.id,
        metadata: {
          name: rule.name,
          device: input.device.name,
          metric: rule.metric,
          detail,
          ...input.metadata,
        },
      },
    });
    const reading = { deviceId: input.device.id, deviceName: input.device.name, value: 1, breached: true, detail };
    await notify(rule, reading, "firing", now);
    await queueAiInvestigation(rule, reading, now);
  }
  return fired;
}

// ── Evaluation ──────────────────────────────────────────────────────────────

export interface Reading {
  deviceId: string;
  deviceName: string;
  value: number;
  breached: boolean;
  /** Human context for the notification, e.g. which checks fail. */
  detail?: string;
}

/**
 * Evaluates every enabled rule and fires or resolves as needed.
 *
 * The `forMinutes` dwell is what makes this usable: without it a single spiky
 * sample pages someone at 03:00. A rule only fires once its condition has held
 * continuously, and resolves as soon as it stops.
 *
 * Maintenance windows: when a rule would fire on a device inside a window
 * that suppresses alerts, it does not. The state stays OK with `since` kept,
 * so the dwell keeps counting, and `suppressedAt` marks the breach as
 * recorded. Once the window ends, the next evaluation fires normally if the
 * condition still holds (it has held for longer than forMinutes), exactly
 * once, because only a real firing sets FIRING. A breach that clears inside
 * the window never fires. An alert already FIRING when the window opens
 * stays firing and still resolves (and notifies) as usual.
 */
export async function evaluateAlerts(now: Date = new Date()): Promise<number> {
  const rules = await prisma.alertRule.findMany({
    where: { enabled: true, metric: { notIn: [...EVENT_METRICS] } },
  });
  const maintenance = new MaintenanceLookup(now);
  let fired = 0;

  for (const rule of rules) {
    const devices = await prisma.device.findMany({
      where: { teamId: rule.teamId },
      select: {
        id: true,
        name: true,
        status: true,
        lastSeenAt: true,
        groupId: true,
        metrics: { orderBy: { recordedAt: "desc" }, take: 1 },
      },
    });
    const groupOf = new Map(devices.map((d) => [d.id, d.groupId]));

    const failing =
      rule.metric === AlertMetric.COMPLIANCE
        ? await failingChecksByDevice(rule.teamId, rule.threshold)
        : null;
    const integrity =
      rule.metric === AlertMetric.TAMPER
        ? await integrityByDevice(devices.map((d) => d.id))
        : null;

    const readings: Reading[] = devices.map((d) => {
      if (failing) {
        const checks = failing.get(d.id) ?? [];
        return {
          deviceId: d.id,
          deviceName: d.name,
          value: checks.length,
          breached: checks.length > 0,
          detail: checks.join(", "),
        };
      }
      if (integrity) {
        const row = integrity.get(d.id);
        const suspected = row?.state === "SUSPECTED";
        return {
          deviceId: d.id,
          deviceName: d.name,
          value: suspected ? 1 : 0,
          breached: suspected,
          detail: suspected ? row!.reasons.join("; ") : undefined,
        };
      }
      if (rule.metric === AlertMetric.OFFLINE) {
        return {
          deviceId: d.id,
          deviceName: d.name,
          value: d.status === DeviceStatus.ONLINE ? 0 : 1,
          breached: d.status !== DeviceStatus.ONLINE,
        };
      }
      const m = d.metrics[0];
      // No sample yet is not a breach; it is an absence of evidence.
      if (!m) {
        return { deviceId: d.id, deviceName: d.name, value: 0, breached: false };
      }
      const value =
        rule.metric === AlertMetric.CPU
          ? m.cpuPercent
          : rule.metric === AlertMetric.MEMORY
            ? m.memPercent
            : m.diskPercent;
      return {
        deviceId: d.id,
        deviceName: d.name,
        value,
        breached: value >= rule.threshold,
      };
    });

    for (const reading of readings) {
      const existing = await prisma.alertRuleState.findUnique({
        where: {
          ruleId_deviceId: { ruleId: rule.id, deviceId: reading.deviceId },
        },
      });

      if (reading.breached) {
        const since = existing?.since ?? now;
        const heldFor = (now.getTime() - since.getTime()) / 60_000;
        let shouldFire =
          heldFor >= rule.forMinutes && existing?.state !== AlertState.FIRING;
        let suppressedAt = existing?.suppressedAt ?? null;
        if (shouldFire) {
          const held = await maintenance.suppressing(rule.teamId, {
            id: reading.deviceId,
            groupId: groupOf.get(reading.deviceId) ?? null,
          });
          if (held) {
            shouldFire = false;
            await recordSuppression({
              teamId: rule.teamId,
              window: held.window,
              rule,
              device: { id: reading.deviceId, name: reading.deviceName },
              detail: reading.detail ?? `value ${Math.round(reading.value)}`,
              newFiring: suppressedAt === null,
              at: now,
            });
            suppressedAt ??= now;
          }
        }
        if (shouldFire) suppressedAt = null;

        await prisma.alertRuleState.upsert({
          where: {
            ruleId_deviceId: { ruleId: rule.id, deviceId: reading.deviceId },
          },
          create: {
            ruleId: rule.id,
            deviceId: reading.deviceId,
            state: shouldFire ? AlertState.FIRING : AlertState.OK,
            since,
            lastValue: reading.value,
            firedAt: shouldFire ? now : null,
            suppressedAt,
          },
          update: {
            state: shouldFire ? AlertState.FIRING : (existing?.state ?? AlertState.OK),
            since,
            lastValue: reading.value,
            suppressedAt,
            ...(shouldFire ? { firedAt: now, resolvedAt: null } : {}),
          },
        });

        if (shouldFire) {
          fired += 1;
          await onFire(rule, reading, now);
        }
      } else if (existing) {
        const wasFiring = existing.state === AlertState.FIRING;
        await prisma.alertRuleState.update({
          where: { id: existing.id },
          data: {
            state: AlertState.OK,
            since: null,
            lastValue: reading.value,
            suppressedAt: null,
            ...(wasFiring ? { resolvedAt: now } : {}),
          },
        });
        if (wasFiring) await onResolve(rule, reading, now);
      }
    }
  }

  return fired;
}

type FiringRule = {
  id: string;
  teamId: string;
  userId: string;
  name: string;
  metric: AlertMetric;
  threshold: number;
  webhookUrl: string | null;
  aiInvestigate: boolean;
  aiRunAsUserId: string | null;
};

/** Never lets an investigation problem get in the way of the alert itself. */
async function queueAiInvestigation(rule: FiringRule, reading: Reading, now: Date) {
  if (!rule.aiInvestigate) return;
  try {
    const { queueInvestigation } = await import("@/server/modules/ai/investigation.service");
    await queueInvestigation(rule, reading, now);
  } catch (err) {
    log.error("could not queue AI investigation", { rule: rule.name, error: String(err) });
  }
}

async function onFire(
  rule: FiringRule,
  reading: Reading,
  now: Date,
) {
  log.warn("alert fired", {
    rule: rule.name,
    device: reading.deviceName,
    value: reading.value,
  });
  await prisma.auditLog.create({
    data: {
      userId: rule.userId,
      teamId: rule.teamId,
      action: AuditAction.ALERT_FIRED,
      targetType: "alert_rule",
      targetId: rule.id,
      metadata: {
        name: rule.name,
        device: reading.deviceName,
        metric: rule.metric,
        value: Math.round(reading.value),
      },
    },
  });
  await notify(rule, reading, "firing", now);
  await queueAiInvestigation(rule, reading, now);
}

async function onResolve(
  rule: { id: string; teamId: string; name: string; metric: AlertMetric; threshold: number; webhookUrl: string | null },
  reading: Reading,
  now: Date,
) {
  log.info("alert resolved", { rule: rule.name, device: reading.deviceName });
  await notify(rule, reading, "resolved", now);
}

/**
 * Posts to the rule's webhook, falling back to the team's.
 *
 * The payload carries both a `text` field (which Slack and Discord render
 * directly) and structured fields, so one URL works for a chat channel or a
 * generic receiver without configuration.
 */
async function notify(
  rule: { teamId: string; name: string; metric: AlertMetric; threshold: number; webhookUrl: string | null },
  reading: Reading,
  state: "firing" | "resolved",
  now: Date,
) {
  const team = await prisma.team.findUnique({
    where: { id: rule.teamId },
    select: {
      webhookUrl: true,
      telegramBotToken: true,
      telegramChatId: true,
    },
  });
  const url = rule.webhookUrl ?? team?.webhookUrl ?? null;
  const telegramReady = Boolean(
    team?.telegramBotToken && team?.telegramChatId,
  );
  if (!url && !telegramReady) return;

  const unit =
    rule.metric === AlertMetric.OFFLINE || rule.metric === AlertMetric.TAMPER ? "" : "%";
  let summary =
    state === "firing"
      ? rule.metric === AlertMetric.OFFLINE
        ? `🔴 ${reading.deviceName} is offline (${rule.name})`
        : `🔴 ${rule.name}: ${reading.deviceName} at ${Math.round(reading.value)}${unit} (threshold ${rule.threshold}${unit})`
      : rule.metric === AlertMetric.OFFLINE
        ? `✅ ${reading.deviceName} is back online (${rule.name})`
        : `✅ ${rule.name} resolved on ${reading.deviceName} (${Math.round(reading.value)}${unit})`;
  if (EVENT_METRICS.includes(rule.metric)) {
    const icon =
      rule.metric === AlertMetric.DEVICE_IP_BLOCKED || (rule.metric === AlertMetric.VULNERABILITY && rule.threshold >= 4)
        ? "🔴"
        : "🟠";
    summary = `${icon} ${rule.name}: ${reading.detail ?? reading.deviceName}`;
  } else if (rule.metric === AlertMetric.COMPLIANCE) {
    const severity =
      SEVERITY_LABELS[COMPLIANCE_SEVERITIES[rule.threshold - 1] ?? "INFO"].toLowerCase();
    const n = Math.round(reading.value);
    summary =
      state === "firing"
        ? `🔴 ${rule.name}: ${reading.deviceName} fails ${n} compliance check${n === 1 ? "" : "s"} (${severity} or worse): ${reading.detail}`
        : `✅ ${rule.name}: ${reading.deviceName} passes its ${severity}-or-worse compliance checks again`;
  }

  if (rule.metric === AlertMetric.TAMPER) {
    summary =
      state === "firing"
        ? `🔴 ${rule.name}: agent integrity on ${reading.deviceName} changed outside Zenstier: ${reading.detail ?? "see the device page"}`
        : `✅ ${rule.name}: ${reading.deviceName}'s agent state was accepted as its new baseline`;
  }

  await deliver(url, telegramReady ? team : null, summary, {
    state,
    rule: rule.name,
    metric: rule.metric,
    threshold: rule.threshold,
    device: reading.deviceName,
    value: reading.value,
    ...(reading.detail ? { detail: reading.detail } : {}),
    at: now.toISOString(),
  });
}

/**
 * Channels are independent: a broken webhook must not suppress Telegram, and
 * neither may stop alerts being evaluated or recorded. Returns which channels
 * accepted the message.
 */
async function deliver(
  url: string | null,
  telegram: { telegramBotToken: string | null; telegramChatId: string | null } | null,
  summary: string,
  structured: Record<string, unknown>,
): Promise<{ webhook: boolean; telegram: boolean }> {
  const result = { webhook: false, telegram: false };
  if (url) {
    try {
      const response = await safeFetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: summary,
          content: summary, // Discord uses `content`
          zenstier: structured,
        }),
      });
      result.webhook = response.ok;
      if (!response.ok) {
        log.warn("webhook rejected", { status: response.status });
      }
    } catch (err) {
      log.warn("webhook delivery failed", { error: String(err) });
    }
  }

  if (telegram?.telegramBotToken && telegram.telegramChatId) {
    const sent = await sendTelegram(
      telegram.telegramBotToken,
      telegram.telegramChatId,
      // Telegram refuses messages over 4096 characters.
      summary.length > 4000 ? `${summary.slice(0, 3999)}…` : summary,
    );
    result.telegram = sent.ok;
    if (!sent.ok) {
      log.warn("telegram delivery failed", { error: sent.error });
    }
  }
  return result;
}

/**
 * Sends a message through the team's alert channels: `webhookUrl` if given,
 * else the team webhook, plus the team's Telegram chat. For AI results
 * (investigations, scheduled tasks), which reuse the alert channels rather
 * than having their own.
 */
export async function sendTeamNotification(
  teamId: string,
  input: { webhookUrl?: string | null; text: string; structured: Record<string, unknown> },
): Promise<{ webhook: boolean; telegram: boolean }> {
  const team = await prisma.team.findUnique({
    where: { id: teamId },
    select: { webhookUrl: true, telegramBotToken: true, telegramChatId: true },
  });
  if (!team) return { webhook: false, telegram: false };
  return deliver(input.webhookUrl ?? team.webhookUrl ?? null, team, input.text, input.structured);
}
