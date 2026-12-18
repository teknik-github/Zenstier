/**
 * Zenstier MQTT ingest worker.
 *
 * Runs as a SEPARATE process from the Next.js server, deliberately:
 *
 *  - It is the single writer of inbound facts (device presence, command
 *    output, terminal command status). Running it inside Next would mean one
 *    subscription per server instance, and every instance racing to write the
 *    same rows.
 *  - Next dev's HMR would otherwise accumulate broker connections, and
 *    `instrumentation.ts` also executes in build/prerender workers.
 *
 * Fan-out to browsers goes through Redis pub/sub, which the SSE route handlers
 * subscribe to.
 */
import "dotenv/config";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import mqtt, { type MqttClient } from "mqtt";
import { env } from "@/server/config/env";
import { logger } from "@/server/infrastructure/logger/logger";
import { prisma } from "@/server/infrastructure/db/prisma";
import { DeviceStatus, CommandStatus } from "@/generated/prisma/enums";
import { deviceIdFromTopic, logTopics, logsTopic, ptyTopic, topics } from "@/lib/protocol";
import { REAPER_TIMEOUT_ERROR } from "@/lib/command-status";
import { publish, deviceChannel } from "@/server/infrastructure/events/bus";
import { handleResult, handleStatus, STALE_AFTER_MS } from "./handlers";
import { CONNECTION_EVENTS_TOPIC } from "@/server/infrastructure/mqtt/roles";
import { parseConnectionEvent } from "@/lib/broker-connection-event";
import {
  handlePtyOutput,
  reapTerminals,
} from "@/server/modules/terminal/terminal.service";
import {
  startWorkerHeartbeat,
  timed,
} from "@/server/modules/metrics/worker-heartbeat";
import { relayLogsFrame } from "@/server/modules/logs/relay";

const log = logger.child({ module: "worker" });

const SYS_UPTIME = "$SYS/broker/uptime";
/** Suppression window after a broker restart, ~3x keepalive + slack. */
const GRACE_WINDOW_MS = 120_000;
const REAPER_INTERVAL_MS = 15_000;
/** Roll-up and prune. Hourly is enough: buckets only close once an hour. */
const RETENTION_INTERVAL_MS = 60 * 60_000;
/** Cron granularity is one minute, so checking twice a minute is ample. */
const SCHEDULER_INTERVAL_MS = 30_000;
/** Agents heartbeat every 30s; evaluating each minute is enough resolution. */
const ALERT_INTERVAL_MS = 60_000;
/** Audit sinks only send rows older than their 30s settle window anyway. */
const AUDIT_SINK_INTERVAL_MS = 15_000;
/** Freshness rules and group moves; facts arrive at most every few hours. */
const COMPLIANCE_INTERVAL_MS = 10 * 60_000;
/** Staged agent rollouts; soak and wave timings are minutes. */
const ROLLOUT_INTERVAL_MS = 15_000;
/** Broker credential rotation: dispatch, acknowledgement timeouts, interval. */
const CREDENTIAL_ROTATION_INTERVAL_MS = 5_000;
/**
 * Device address policies: the broker plugin's set against the database.
 * Also run on every broker (re)connect, which is when a restarted broker
 * with a lost state file needs it.
 */
const IP_POLICY_SYNC_INTERVAL_MS = 5 * 60_000;
/** Orphaned device credentials are removed after two consecutive sightings. */
const BROKER_ORPHAN_INTERVAL_MS = 10 * 60_000;
/** Deletes AI conversations past each team's retention setting. */
const AI_RETENTION_INTERVAL_MS = 60 * 60_000;
/** Telegram bots: start/stop poll loops, send approval cards. */
const TELEGRAM_INTERVAL_MS = 5_000;
/** Alert investigations and scheduled AI tasks; cron granularity is a minute. */
const AI_AUTOMATION_INTERVAL_MS = 30_000;
/** Vulnerability scans: new inventories and the daily refresh. */
const VULN_SCAN_INTERVAL_MS = 2 * 60_000;

let graceUntil = 0;
let client: MqttClient | null = null;

function caOption() {
  if (!env.MQTT_CA_FILE) return {};
  try {
    return {
      ca: [readFileSync(resolve(/* turbopackIgnore: true */ process.cwd(), env.MQTT_CA_FILE))],
      rejectUnauthorized: true,
    };
  } catch (err) {
    log.warn("CA file unreadable, falling back to system trust", {
      error: String(err),
    });
    return {};
  }
}

async function onMessage(topic: string, payload: Buffer) {
  try {
    if (topic === SYS_UPTIME) {
      const seconds = parseInt(payload.toString(), 10);
      // A freshly restarted broker means every agent is about to reconnect at
      // once. Suppress offline transitions so a restart doesn't look like a
      // fleet-wide outage.
      if (Number.isFinite(seconds) && seconds < 120) {
        graceUntil = Date.now() + GRACE_WINDOW_MS;
        log.warn("broker restart detected, entering grace window", { seconds });
      }
      return;
    }

    if (topic === CONNECTION_EVENTS_TOPIC) {
      const event = parseConnectionEvent(payload);
      if (!event) {
        log.warn("unparseable broker connection event");
        return;
      }
      const { handleConnectionEvent } = await import(
        "@/server/modules/devices/ip-observations"
      );
      await handleConnectionEvent(event);
      return;
    }

    const pty = ptyTopic(topic);
    if (pty) {
      await handlePtyOutput(pty.deviceId, pty.sessionId, payload);
      return;
    }

    const logs = logsTopic(topic);
    if (logs) {
      await relayLogsFrame(logs.deviceId, logs.sessionId, payload);
      return;
    }

    const deviceId = deviceIdFromTopic(topic);
    if (!deviceId) return;

    if (topic.endsWith("/status")) await handleStatus(deviceId, payload);
    else if (topic.endsWith("/result")) await handleResult(deviceId, payload);
  } catch (err) {
    log.error("message handler failed", { topic, error: String(err) });
  }
}

/**
 * Backstop for presence and command lifetimes.
 *
 * LWT gives fast detection (~45s) but is lost if the broker restarts or
 * persistence is off; `lastSeenAt` is the ground truth.
 */
async function reap() {
  if (Date.now() < graceUntil) return;
  if (!client?.connected) return; // We are blind, not informed.

  const staleBefore = new Date(Date.now() - STALE_AFTER_MS);
  const stale = await prisma.device.findMany({
    where: {
      status: DeviceStatus.ONLINE,
      OR: [{ lastSeenAt: { lt: staleBefore } }, { lastSeenAt: null }],
    },
    select: { deviceId: true },
  });

  for (const device of stale) {
    await prisma.device.update({
      where: { deviceId: device.deviceId },
      data: { status: DeviceStatus.OFFLINE },
    });
    await publish(deviceChannel(device.deviceId), {
      type: "device.status",
      deviceId: device.deviceId,
      status: "OFFLINE",
      lastSeenAt: null,
    });
    log.info("device marked offline by reaper", { deviceId: device.deviceId });
  }

  await reapTerminals().catch((err) =>
    log.error("terminal reaper failed", { error: String(err) }),
  );

  const { expireApprovalRequests } = await import(
    "@/server/modules/approvals/approval.service"
  );
  await expireApprovalRequests().catch((err) =>
    log.error("approval expiry failed", { error: String(err) }),
  );

  // Fail commands whose agent never reported back.
  const overdue = await prisma.command.findMany({
    where: {
      status: { in: [CommandStatus.DISPATCHED, CommandStatus.RUNNING] },
      dispatchedAt: { not: null },
    },
    select: { id: true, timeoutMs: true, dispatchedAt: true, device: { select: { deviceId: true } } },
    take: 200,
  });

  const now = Date.now();
  for (const cmd of overdue) {
    const deadline =
      (cmd.dispatchedAt?.getTime() ?? now) + cmd.timeoutMs + 30_000;
    if (now < deadline) continue;

    // Conditional: a result that landed since the query above wins.
    const { count } = await prisma.command.updateMany({
      where: {
        id: cmd.id,
        status: { in: [CommandStatus.DISPATCHED, CommandStatus.RUNNING] },
      },
      data: {
        status: CommandStatus.TIMEOUT,
        finishedAt: new Date(),
        error: REAPER_TIMEOUT_ERROR,
      },
    });
    if (count === 0) continue;
    await publish(deviceChannel(cmd.device.deviceId), {
      type: "command.result",
      commandId: cmd.id,
      deviceId: cmd.device.deviceId,
      status: CommandStatus.TIMEOUT,
      exitCode: null,
      stdout: "",
      stderr: "",
      truncated: false,
      durationMs: null,
      error: REAPER_TIMEOUT_ERROR,
    });
  }
}

async function main() {
  log.info("starting MQTT ingest worker", { broker: env.MQTT_URL });

  client = mqtt.connect(env.MQTT_URL, {
    // A STABLE client id is deliberate: MQTT brokers evict an existing session
    // when a new client connects with the same id, so starting a second worker
    // kicks the first instead of both writing the same rows. Override
    // ZENSTIER_WORKER_ID only when intentionally sharding.
    clientId: process.env.ZENSTIER_WORKER_ID ?? "zenstier-worker",
    username: env.MQTT_BACKEND_USERNAME,
    password: env.MQTT_BACKEND_PASSWORD,
    protocolVersion: 4,
    clean: true,
    reconnectPeriod: 2_000,
    connectTimeout: 10_000,
    ...caOption(),
  });

  client.on("connect", () => {
    log.info("worker connected to broker");
    // Retained status messages arrive immediately, giving a full fleet
    // snapshot with no polling.
    client!.subscribe(
      [topics.allResults, topics.allStatus, topics.allPtyOut, logTopics.allOut, SYS_UPTIME, CONNECTION_EVENTS_TOPIC],
      { qos: 1 },
      (err, granted) => {
        if (err) return log.error("subscribe failed", { error: String(err) });
        const denied = (granted ?? []).filter((g) => g.qos === 128);
        if (denied.length) {
          log.error("subscriptions denied by broker ACL", {
            topics: denied.map((d) => d.topic),
          });
        }
        log.info("worker subscribed", {
          topics: (granted ?? []).map((g) => g.topic),
        });
        // After the subscription, so a device connecting meanwhile is caught
        // by one or the other.
        void runIpPolicySync()
          .then(async () => {
            const { backfillLiveConnections } = await import(
              "@/server/modules/devices/ip-observations"
            );
            const n = await backfillLiveConnections();
            if (n) log.info("recorded addresses of already-connected devices", { count: n });
          })
          .catch((err) =>
            log.error("device address policy sync failed", { error: String(err) }),
          );
      },
    );
  });

  client.on("message", (topic, payload) => void onMessage(topic, payload));
  client.on("error", (err) => log.error("worker mqtt error", { error: String(err) }));
  client.on("close", () => log.warn("worker connection closed"));
  client.on("reconnect", () => log.info("worker reconnecting"));

  const stopHeartbeat = startWorkerHeartbeat(() => client?.connected ?? false);

  // One-off data migration: alert bot tokens written before they were sealed.
  void import("@/server/modules/alerts/alert.service")
    .then(({ sealLegacyAlertBotTokens }) => sealLegacyAlertBotTokens())
    .catch((err) => log.error("could not seal legacy alert bot tokens", { error: String(err) }));

  const runIpPolicySync = timed("ip_policy_sync", async () => {
    const { syncBrokerPolicies } = await import(
      "@/server/modules/devices/ip-policy"
    );
    await syncBrokerPolicies();
  });
  const ipPolicySync = setInterval(() => {
    void runIpPolicySync().catch((err) =>
      log.error("device address policy sync failed", { error: String(err) }),
    );
  }, IP_POLICY_SYNC_INTERVAL_MS);

  const runOrphanSweep = timed("broker_orphans", async () => {
    const { sweepOrphanCredentials } = await import(
      "@/server/modules/devices/broker-orphans"
    );
    await sweepOrphanCredentials();
  });
  const orphanSweep = setInterval(() => {
    void runOrphanSweep().catch((err) =>
      log.error("orphaned credential sweep failed", { error: String(err) }),
    );
  }, BROKER_ORPHAN_INTERVAL_MS);

  const runReap = timed("reaper", reap);
  const reaper = setInterval(() => void runReap().catch((err) =>
    log.error("reaper failed", { error: String(err) }),
  ), REAPER_INTERVAL_MS);

  const { runMetricRetention } = await import(
    "@/server/modules/devices/retention.service"
  );
  const runRetention = timed("retention", () => runMetricRetention());
  const retain = () =>
    void runRetention().catch((err) =>
      log.error("metric retention failed", { error: String(err) }),
    );
  retain(); // once at startup, so an upgrade drains any backlog immediately
  const retention = setInterval(retain, RETENTION_INTERVAL_MS);

  const { pruneTransfers } = await import(
    "@/server/modules/transfers/transfer.service"
  );
  const runPrune = timed("file_pruner", () => pruneTransfers());
  const pruneFiles = () =>
    void runPrune().catch((err) =>
      log.error("file transfer pruning failed", { error: String(err) }),
    );
  pruneFiles();
  const filePruner = setInterval(pruneFiles, 5 * 60_000);

  const { runDueSchedules } = await import(
    "@/server/modules/schedules/schedule.service"
  );
  const runSchedules = timed("scheduler", () => runDueSchedules());
  const scheduler = setInterval(() => {
    void runSchedules().catch((err) =>
      log.error("scheduler failed", { error: String(err) }),
    );
  }, SCHEDULER_INTERVAL_MS);

  const { evaluateAlerts } = await import(
    "@/server/modules/alerts/alert.service"
  );
  const runAlerts = timed("alerts", () => evaluateAlerts());
  const alerts = setInterval(() => {
    void runAlerts().catch((err) =>
      log.error("alert evaluation failed", { error: String(err) }),
    );
  }, ALERT_INTERVAL_MS);

  const { deliverAuditSinks } = await import(
    "@/server/modules/audit/audit-sink.service"
  );
  const runAuditSinks = timed("audit_sinks", () => deliverAuditSinks());
  const auditSinks = setInterval(() => {
    void runAuditSinks().catch((err) =>
      log.error("audit sink delivery failed", { error: String(err) }),
    );
  }, AUDIT_SINK_INTERVAL_MS);

  const { sweepCompliance } = await import(
    "@/server/modules/compliance/compliance.service"
  );
  const runCompliance = timed("compliance", () => sweepCompliance());
  const compliance = setInterval(() => {
    void runCompliance().catch((err) =>
      log.error("compliance sweep failed", { error: String(err) }),
    );
  }, COMPLIANCE_INTERVAL_MS);

  // advanceRollouts guards itself, so a slow tick makes the next a no-op.
  const { advanceRollouts } = await import(
    "@/server/modules/rollouts/rollout.driver"
  );
  const runRollouts = timed("rollouts", () => advanceRollouts());
  const rollouts = setInterval(() => {
    void runRollouts().catch((err) =>
      log.error("rollout driver failed", { error: String(err) }),
    );
  }, ROLLOUT_INTERVAL_MS);

  // runCredentialRotation skips a tick while the previous one still runs.
  const { runCredentialRotation } = await import(
    "@/server/modules/devices/credential-rotation"
  );
  const runRotation = timed("credential_rotation", () => runCredentialRotation());
  const credentialRotation = setInterval(() => {
    void runRotation().catch((err) =>
      log.error("credential rotation failed", { error: String(err) }),
    );
  }, CREDENTIAL_ROTATION_INTERVAL_MS);

  const { pruneExpiredSessions } = await import("@/server/modules/ai/session.service");
  const runAiRetention = timed("ai_retention", () => pruneExpiredSessions());
  const pruneAi = () =>
    void runAiRetention().catch((err) =>
      log.error("ai session retention failed", { error: String(err) }),
    );
  pruneAi();
  const aiRetention = setInterval(pruneAi, AI_RETENTION_INTERVAL_MS);

  const { createTelegramGateway } = await import("@/server/modules/telegram/poller");
  const telegram = createTelegramGateway();
  const runTelegram = timed("telegram_gateway", () => telegram.tick());
  const tickTelegram = () =>
    void runTelegram().catch((err) =>
      log.error("telegram gateway failed", { error: String(err) }),
    );
  tickTelegram();
  const telegramTimer = setInterval(tickTelegram, TELEGRAM_INTERVAL_MS);
  // Only claims and launches; runs continue in the background, bounded.
  const { runAiAutomation } = await import("@/server/modules/ai/automation.driver");
  const runAutomation = timed("ai_automation", () => runAiAutomation());
  const aiAutomation = setInterval(() => {
    void runAutomation().catch((err) =>
      log.error("ai automation failed", { error: String(err) }),
    );
  }, AI_AUTOMATION_INTERVAL_MS);

  // runVulnScan skips a tick while the previous one still runs.
  const { runVulnScan } = await import("@/server/modules/vulnerabilities/scan.service");
  const runVuln = timed("vuln_scan", () => runVulnScan());
  const vulnScan = setInterval(() => {
    void runVuln().catch((err) =>
      log.error("vulnerability scan failed", { error: String(err) }),
    );
  }, VULN_SCAN_INTERVAL_MS);

  const shutdown = async (signal: string) => {
    log.info("shutting down", { signal });
    clearInterval(aiRetention);
    clearInterval(aiAutomation);
    clearInterval(reaper);
    clearInterval(retention);
    clearInterval(filePruner);
    clearInterval(scheduler);
    clearInterval(alerts);
    clearInterval(auditSinks);
    clearInterval(compliance);
    stopHeartbeat();
    clearInterval(rollouts);
    clearInterval(credentialRotation);
    clearInterval(ipPolicySync);
    clearInterval(orphanSweep);
    clearInterval(telegramTimer);
    clearInterval(vulnScan);
    try {
      await telegram.stop();
      await client?.endAsync();
      await prisma.$disconnect();
    } finally {
      process.exit(0);
    }
  };

  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}

main().catch((err) => {
  log.error("worker failed to start", { error: String(err) });
  process.exit(1);
});
