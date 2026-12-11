import "server-only";
import { createHash, timingSafeEqual } from "node:crypto";
import {
  AlertMetric,
  ApprovalStatus,
  CommandStatus,
  ComplianceSeverity,
  DeviceStatus,
  TransferStatus,
} from "@/generated/prisma/enums";
import { Prisma } from "@/generated/prisma/client";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { redis } from "@/server/infrastructure/events/bus";
import { logger } from "@/server/infrastructure/logger/logger";
import pkg from "../../../../package.json";
import { gauge, renderExposition, type MetricFamily, type Sample } from "./exposition";
import {
  HEARTBEAT_STALE_MS,
  WORKER_TIMERS,
  readWorkerHeartbeat,
} from "./worker-heartbeat";

/**
 * Instance-wide operator metrics for Prometheus.
 *
 * Deliberately not per team: no team, device or command-text labels, so the
 * series count stays fixed as tenants and fleets grow. The only per-object
 * label is the audit sink id (at most five sinks per team, and opaque).
 *
 * Every query is a count or group-by on an indexed column, run in parallel. A
 * collector that fails or exceeds COLLECTOR_TIMEOUT_MS is left out of the
 * scrape and reported by `zenstier_metrics_collector_success`, so one bad
 * query or a down Redis never hides the rest. The rendered page is cached for
 * CACHE_TTL_MS and concurrent scrapes share one refresh, so aggressive
 * scraping costs Postgres at most one round of queries per window.
 */

const log = logger.child({ module: "metrics" });

const CACHE_TTL_MS = 10_000;
const COLLECTOR_TIMEOUT_MS = 5_000;
/** Distinct agent versions exported; the rest fold into "other". */
const MAX_AGENT_VERSIONS = 20;
const MAX_LABEL_LENGTH = 64;
/** Audit-sink lag is counted up to this many events, then saturates. */
export const SINK_LAG_CAP = 100_000;

const NON_TERMINAL: CommandStatus[] = [
  CommandStatus.PENDING,
  CommandStatus.DISPATCHED,
  CommandStatus.RUNNING,
];

const processStartedAt = Date.now();

const WORKER_UP_HELP =
  "1 when the worker's Redis heartbeat is present and under 45s old; 0 when it is missing, stale or unreadable.";

// ── Authentication ─────────────────────────────────────────────────────────

export type MetricsAuth = "disabled" | "unauthorized" | "ok";

function digest(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

/**
 * Checks `Authorization: Bearer <METRICS_TOKEN>`. Both sides are hashed first
 * so timingSafeEqual compares equal lengths and the token's length does not
 * leak through timing either.
 */
export function checkMetricsAuth(authorization: string | null): MetricsAuth {
  const expected = env.METRICS_TOKEN;
  if (!expected) return "disabled";
  const match = /^Bearer[ \t]+(\S+)[ \t]*$/i.exec(authorization ?? "");
  const presented = match?.[1] ?? "";
  return timingSafeEqual(digest(presented), digest(expected)) ? "ok" : "unauthorized";
}

// ── Collectors ─────────────────────────────────────────────────────────────

const seconds = (ms: number) => ms / 1000;

function ageSeconds(oldest: Date | null | undefined, now: number): number {
  return oldest ? Math.max(0, seconds(now - oldest.getTime())) : 0;
}

/** One sample per enum value, zero-filled, so a series never just vanishes. */
function byEnum<T extends string>(
  values: readonly T[],
  label: string,
  counts: Map<string, number>,
): Sample[] {
  return values.map((v) => ({ labels: { [label]: v }, value: counts.get(v) ?? 0 }));
}

function truncateLabel(value: string): string {
  return value.length > MAX_LABEL_LENGTH ? value.slice(0, MAX_LABEL_LENGTH) : value;
}

async function collectDb(): Promise<MetricFamily[]> {
  await prisma.$queryRaw`SELECT 1`;
  return [];
}

async function collectDevices(): Promise<MetricFamily[]> {
  const [byStatus, byVersion] = await Promise.all([
    prisma.device.groupBy({ by: ["status"], _count: { _all: true } }),
    prisma.device.groupBy({ by: ["agentVersion"], _count: { _all: true } }),
  ]);

  // agent_version is reported by the agent, so it is capped twice: by length,
  // and to the most common versions, in case something reports junk.
  const versions = new Map<string, number>();
  for (const row of byVersion) {
    const key = row.agentVersion ? truncateLabel(row.agentVersion) : "unknown";
    versions.set(key, (versions.get(key) ?? 0) + row._count._all);
  }
  const ranked = [...versions].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const kept = ranked.slice(0, MAX_AGENT_VERSIONS);
  const other = ranked.slice(MAX_AGENT_VERSIONS).reduce((n, [, c]) => n + c, 0);
  if (other > 0) kept.push(["other", other]);

  return [
    {
      name: "zenstier_devices",
      help: "Enrolled devices by connection status.",
      type: "gauge",
      samples: byEnum(
        Object.values(DeviceStatus),
        "status",
        new Map(byStatus.map((r) => [r.status, r._count._all])),
      ),
    },
    {
      name: "zenstier_devices_by_agent_version",
      help: `Enrolled devices by reported agent version (top ${MAX_AGENT_VERSIONS}, the rest as "other").`,
      type: "gauge",
      samples: kept.map(([version, value]) => ({ labels: { version }, value })),
    },
  ];
}

async function collectCommands(now: number): Promise<MetricFamily[]> {
  const since = new Date(now - 60 * 60_000);
  const [inFlight, oldest, recent] = await Promise.all([
    // Served by the status index: non-terminal rows are few.
    prisma.command.groupBy({
      by: ["status"],
      where: { status: { in: NON_TERMINAL } },
      _count: { _all: true },
    }),
    prisma.command.aggregate({
      where: { status: { in: NON_TERMINAL } },
      _min: { createdAt: true },
    }),
    // There is no index on created_at alone, only (team_id, created_at), so a
    // plain WHERE created_at >= … would scan the whole history. Driving the
    // scan from teams turns it into one index range per team.
    prisma.$queryRaw<{ status: string; n: bigint }[]>(Prisma.sql`
      SELECT c.status::text AS status, count(*) AS n
      FROM teams t
      CROSS JOIN LATERAL (
        SELECT h.status FROM command_history h
        WHERE h.team_id = t.id AND h.created_at >= ${since}
      ) c
      GROUP BY c.status
    `),
  ]);

  return [
    {
      name: "zenstier_commands_in_flight",
      help: "Commands not yet in a terminal state, by status.",
      type: "gauge",
      samples: byEnum(
        NON_TERMINAL,
        "status",
        new Map(inFlight.map((r) => [r.status, r._count._all])),
      ),
    },
    gauge(
      "zenstier_commands_oldest_in_flight_age_seconds",
      "Age of the oldest command not yet in a terminal state; 0 when there is none.",
      ageSeconds(oldest._min.createdAt, now),
    ),
    {
      name: "zenstier_commands_last_hour",
      help: "Commands created in the last hour, by current status.",
      type: "gauge",
      samples: byEnum(
        Object.values(CommandStatus),
        "status",
        new Map(recent.map((r) => [r.status, Number(r.n)])),
      ),
    },
  ];
}

async function collectApprovals(now: number): Promise<MetricFamily[]> {
  // Counts every request kind together: no filter beyond status.
  const pending = await prisma.commandApprovalRequest.aggregate({
    where: { status: ApprovalStatus.PENDING },
    _count: { _all: true },
    _min: { createdAt: true },
  });
  return [
    gauge(
      "zenstier_approval_requests_pending",
      "Approval requests waiting for a decision.",
      pending._count._all,
    ),
    gauge(
      "zenstier_approval_requests_oldest_pending_age_seconds",
      "Age of the oldest pending approval request; 0 when there is none.",
      ageSeconds(pending._min.createdAt, now),
    ),
  ];
}

async function collectSessions(): Promise<MetricFamily[]> {
  const [terminals, transfers] = await Promise.all([
    prisma.terminalSession.count({ where: { closedAt: null } }),
    prisma.fileTransfer.groupBy({
      by: ["status"],
      where: { status: { in: [TransferStatus.PENDING, TransferStatus.IN_PROGRESS] } },
      _count: { _all: true },
    }),
  ]);
  return [
    gauge("zenstier_terminal_sessions_open", "Terminal sessions not yet closed.", terminals),
    {
      name: "zenstier_file_transfers_active",
      help: "File transfers not yet finished, by status.",
      type: "gauge",
      samples: byEnum(
        [TransferStatus.PENDING, TransferStatus.IN_PROGRESS],
        "status",
        new Map(transfers.map((r) => [r.status, r._count._all])),
      ),
    },
  ];
}

async function collectAuditSinks(): Promise<MetricFamily[]> {
  // Lag is the rows the worker has yet to deliver: everything in the team's
  // log after the (cursor_at, cursor_id) keyset cursor. The created_at >=
  // bound lets the (team_id, created_at) index serve it; the LIMIT caps the
  // cost of a sink that is far behind (for example a new one replaying
  // history).
  const rows = await prisma.$queryRaw<
    {
      id: string;
      enabled: boolean;
      consecutive_failures: number;
      delivered_count: number;
      last_success_at: Date | null;
      lag: bigint;
    }[]
  >(Prisma.sql`
    SELECT s.id, s.enabled, s.consecutive_failures, s.delivered_count, s.last_success_at,
      (SELECT count(*) FROM (
         SELECT 1 FROM audit_logs a
         WHERE a.team_id = s.team_id
           AND a.created_at >= s.cursor_at
           AND (a.created_at > s.cursor_at OR a.id > s.cursor_id)
         LIMIT ${SINK_LAG_CAP}
       ) pending) AS lag
    FROM audit_sinks s
    ORDER BY s.id
  `);

  const per = (pick: (r: (typeof rows)[number]) => number | null): Sample[] =>
    rows.flatMap((r) => {
      const value = pick(r);
      return value === null ? [] : [{ labels: { sink: r.id }, value }];
    });

  return [
    {
      name: "zenstier_audit_sink_enabled",
      help: "1 when the audit sink is enabled, 0 when paused.",
      type: "gauge",
      samples: per((r) => (r.enabled ? 1 : 0)),
    },
    {
      name: "zenstier_audit_sink_lag_events",
      help: `Audit events not yet delivered to the sink, counted up to ${SINK_LAG_CAP}. Includes events still inside the 30s settle window.`,
      type: "gauge",
      samples: per((r) => Number(r.lag)),
    },
    {
      name: "zenstier_audit_sink_consecutive_failures",
      help: "Failed delivery attempts since the sink's last success.",
      type: "gauge",
      samples: per((r) => r.consecutive_failures),
    },
    {
      name: "zenstier_audit_sink_delivered_events_total",
      help: "Audit events the sink has acknowledged since it was created.",
      type: "counter",
      samples: per((r) => r.delivered_count),
    },
    {
      name: "zenstier_audit_sink_last_success_timestamp_seconds",
      help: "Unix time of the sink's last successful delivery; absent if it never had one.",
      type: "gauge",
      samples: per((r) => (r.last_success_at ? seconds(r.last_success_at.getTime()) : null)),
    },
  ];
}

async function collectCompliance(): Promise<MetricFamily[]> {
  // Results of disabled rules are deleted by the sweep; the enabled filter only
  // covers the window before it runs.
  const rows = await prisma.$queryRaw<{ severity: string; n: bigint }[]>(Prisma.sql`
    SELECT r.severity::text AS severity, count(*) AS n
    FROM compliance_results cr
    JOIN compliance_rules r ON r.id = cr.rule_id
    WHERE cr.status = 'FAIL' AND r.enabled
    GROUP BY r.severity
  `);
  return [
    {
      name: "zenstier_compliance_failing_results",
      help: "(rule, device) pairs currently failing an enabled compliance rule, by rule severity.",
      type: "gauge",
      samples: byEnum(
        Object.values(ComplianceSeverity),
        "severity",
        new Map(rows.map((r) => [r.severity, Number(r.n)])),
      ),
    },
  ];
}

async function collectAlerts(): Promise<MetricFamily[]> {
  const rows = await prisma.$queryRaw<{ metric: string; n: bigint }[]>(Prisma.sql`
    SELECT r.metric::text AS metric, count(*) AS n
    FROM alert_rule_states s
    JOIN alert_rules r ON r.id = s.rule_id
    WHERE s.state = 'FIRING' AND r.enabled
    GROUP BY r.metric
  `);
  return [
    {
      name: "zenstier_alerts_firing",
      help: "(rule, device) alert states currently firing, by rule metric.",
      type: "gauge",
      samples: byEnum(
        Object.values(AlertMetric),
        "metric",
        new Map(rows.map((r) => [r.metric, Number(r.n)])),
      ),
    },
  ];
}

/**
 * The shared client, unless it has lost its connection. With
 * maxRetriesPerRequest: null a command issued while reconnecting waits for the
 * reconnect, so report the outage instead of queueing behind it. A client
 * still making its first connection (the first scrape after a restart) is
 * waited for, within the collector timeout.
 */
function usableRedis() {
  const client = redis();
  if (["reconnecting", "close", "end"].includes(client.status)) {
    throw new Error(`redis is ${client.status}`);
  }
  return client;
}

async function collectRedis(): Promise<MetricFamily[]> {
  await usableRedis().ping();
  return [];
}

async function collectWorker(now: number): Promise<MetricFamily[]> {
  usableRedis();
  const heartbeat = await readWorkerHeartbeat();
  const fresh = heartbeat !== null && now - heartbeat.at <= HEARTBEAT_STALE_MS;
  const families: MetricFamily[] = [
    gauge(
      "zenstier_worker_up",
      WORKER_UP_HELP,
      fresh ? 1 : 0,
    ),
  ];
  if (!heartbeat || !fresh) return families;

  families.push(
    gauge(
      "zenstier_worker_mqtt_connected",
      "1 when the worker is connected to the MQTT broker.",
      heartbeat.mqttConnected ? 1 : 0,
    ),
    gauge(
      "zenstier_worker_start_time_seconds",
      "Unix time the worker process started.",
      seconds(heartbeat.startedAt),
    ),
    {
      name: "zenstier_worker_timer_last_run_timestamp_seconds",
      help: "Unix time each worker timer's job last completed without an error; absent until its first success.",
      type: "gauge",
      samples: WORKER_TIMERS.flatMap((timer) => {
        const at = heartbeat.timers[timer];
        return at === undefined ? [] : [{ labels: { timer }, value: seconds(at) }];
      }),
    },
  );
  return families;
}

// ── Assembly ───────────────────────────────────────────────────────────────

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out after ${ms}ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function render(): Promise<string> {
  const now = Date.now();
  const collectors: [name: string, run: () => Promise<MetricFamily[]>][] = [
    ["db", collectDb],
    ["redis", collectRedis],
    ["devices", collectDevices],
    ["commands", () => collectCommands(now)],
    ["approvals", () => collectApprovals(now)],
    ["sessions", collectSessions],
    ["audit_sinks", collectAuditSinks],
    ["compliance", collectCompliance],
    ["alerts", collectAlerts],
    ["worker", () => collectWorker(now)],
  ];

  const settled = await Promise.allSettled(
    collectors.map(([, run]) => withTimeout(run(), COLLECTOR_TIMEOUT_MS)),
  );

  const ok = new Map<string, boolean>();
  const collected: MetricFamily[] = [];
  settled.forEach((result, i) => {
    const name = collectors[i]![0];
    ok.set(name, result.status === "fulfilled");
    if (result.status === "fulfilled") {
      collected.push(...result.value);
    } else {
      log.warn("metrics collector failed", { collector: name, error: String(result.reason) });
    }
  });

  const families: MetricFamily[] = [
    gauge("zenstier_build_info", "Build information; the value is always 1.", 1, {
      version: pkg.version,
      node_version: process.version,
    }),
    gauge(
      "zenstier_process_start_time_seconds",
      "Unix time this web server process started.",
      seconds(processStartedAt),
    ),
    {
      name: "zenstier_up",
      help: "1 when the dependency answered this scrape.",
      type: "gauge",
      samples: (["db", "redis"] as const).map((component) => ({
        labels: { component },
        value: ok.get(component) ? 1 : 0,
      })),
    },
    {
      name: "zenstier_metrics_collector_success",
      help: "1 when the collector's queries succeeded; a failed collector's metrics are omitted.",
      type: "gauge",
      samples: collectors.map(([name]) => ({
        labels: { collector: name },
        value: ok.get(name) ? 1 : 0,
      })),
    },
    ...collected,
  ];

  // An unreadable heartbeat means the worker's state is unknown; report it
  // down so an alert on zenstier_worker_up == 0 still fires.
  if (!ok.get("worker")) {
    families.push(
      gauge(
        "zenstier_worker_up",
        WORKER_UP_HELP,
        0,
      ),
    );
  }

  families.push(
    gauge(
      "zenstier_metrics_scrape_duration_seconds",
      "Time spent collecting these metrics (cache misses only).",
      seconds(Date.now() - now),
    ),
  );
  return renderExposition(families);
}

let cached: { body: string; expiresAt: number } | null = null;
let inflight: Promise<string> | null = null;

/** The rendered exposition page, from cache when it is under CACHE_TTL_MS old. */
export async function metricsPage(): Promise<string> {
  if (cached && cached.expiresAt > Date.now()) return cached.body;
  // Concurrent scrapes on a cold cache share one round of queries.
  inflight ??= render()
    .then((body) => {
      cached = { body, expiresAt: Date.now() + CACHE_TTL_MS };
      return body;
    })
    .finally(() => {
      inflight = null;
    });
  return inflight;
}
