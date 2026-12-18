import { Prisma } from "@/generated/prisma/client";
import { CommandStatus, DeviceStatus, OutputStream } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { publish, deviceChannel } from "@/server/infrastructure/events/bus";
import {
  GROUPS_ID_PREFIX,
  PINS_ID_PREFIX,
  PROTOCOL_VERSION,
  resultPayloadSchema,
  statusPayloadSchema,
  topics,
  type ResultPayload,
  type StatusPayload,
} from "@/lib/protocol";
import { REAPER_TIMEOUT_ERROR } from "@/lib/command-status";
import {
  OUTPUT_CHUNK_LIMITS,
  OUTPUT_TRUNCATED_SEQ,
  OutputBudget,
} from "@/lib/output-budget";
import {
  isFactsRequestId,
  requestFactsIfDue,
  storeFacts,
} from "@/server/modules/devices/facts.service";
import { completeTransfer } from "@/server/modules/transfers/transfer.service";
import { refreshFactsAfterPatch } from "@/server/modules/patches/patch.service";
import { refreshFactsAfterFirewall } from "@/server/modules/firewall/firewall.service";
import { refreshFactsAfterHostAccess } from "@/server/modules/host-access/host-access.service";
import { recordUpdateRollback } from "@/server/modules/devices/agent-rollback.service";
import {
  handleOpenResult,
  isTerminalCommandId,
} from "@/server/modules/terminal/terminal.service";
import {
  confirmCredentialFromStatus,
  handleCredentialRotationResult,
  isCredentialRotationId,
} from "@/server/modules/devices/credential-rotation";
import { recordIntegrity } from "@/server/modules/devices/integrity.service";
import { pushPinsIfNeeded } from "@/server/modules/devices/tls-pins";
import { pushCommandKeyIfNeeded } from "@/server/modules/devices/command-key";
import { COMMAND_KEY_ID_PREFIX } from "@/lib/command-signing";
import { isLogsRequestId, relayLogsResult } from "@/server/modules/logs/relay";

const log = logger.child({ module: "worker" });

/** A sighting older than this is no longer evidence the device is up. */
export const STALE_AFTER_MS = 180_000;

/**
 * When the agent says it saw itself, not when we happened to read the message.
 *
 * Retained status messages replay the last known state to every subscriber, so
 * a device whose agent died while the broker was also down — no LWT ever fired
 * — arrives at worker startup as a days-old `online`. Stamping `lastSeenAt`
 * with the receive time launders that into a fresh sighting and keeps a dead
 * device ONLINE until the reaper's staleness window elapses all over again.
 *
 * Only `online` payloads carry a meaningful `ts`: a will is composed at connect
 * time, so its `ts` is when the agent started, not when it died.
 *
 * Clamped to now, so a skewed agent clock cannot push `lastSeenAt` into the
 * future and make the device immortal against the reaper.
 */
function observedAt(payload: StatusPayload): Date {
  const now = Date.now();
  if (!payload.ts) return new Date(now);
  const parsed = Date.parse(payload.ts);
  if (!Number.isFinite(parsed)) return new Date(now);
  return new Date(Math.min(parsed, now));
}

/**
 * Presence is fenced by session id.
 *
 * An agent whose TCP connection dies may reconnect and publish `online` before
 * the broker notices the old session is dead (up to 1.5x keepalive later) and
 * fires its retained LWT. Without this fence that late `offline` would
 * overwrite a perfectly healthy device's state.
 */
export async function handleStatus(deviceId: string, raw: Buffer) {
  // A zero-length retained message is a tombstone from device deletion.
  if (raw.length === 0) return;

  let payload: StatusPayload;
  try {
    payload = statusPayloadSchema.parse(JSON.parse(raw.toString()));
  } catch (err) {
    log.warn("invalid status payload", { deviceId, error: String(err) });
    return;
  }

  const device = await prisma.device.findUnique({
    where: { deviceId },
    select: {
      id: true,
      deviceId: true,
      teamId: true,
      name: true,
      currentSessionId: true,
      groupId: true,
      credentialRotationId: true,
      credentialRotationState: true,
      credentialRotationRequestedBy: true,
      arch: true,
      agentVersion: true,
      facts: { select: { collectedAt: true, requestedAt: true } },
    },
  });
  if (!device) {
    log.warn("status for unknown device", { deviceId });
    return;
  }

  // A fact about the past, so recorded even from a stale retained status.
  if (payload.state === "online" && payload.rollback) {
    try {
      await recordUpdateRollback(device, payload.rollback);
    } catch (err) {
      log.error("could not record update rollback", { deviceId, error: String(err) });
    }
  }

  // After the rollback above: a rollback that restored the previous binary
  // is part of the official update flow, not tampering.
  if (payload.state === "online" && payload.integrity) {
    try {
      await recordIntegrity(device, payload.integrity, {
        agentVersion: payload.agent_version ?? null,
      });
    } catch (err) {
      log.error("could not record agent integrity", { deviceId, error: String(err) });
    }
  }

  const sessionId = payload.session_id ?? null;
  let recorded: DeviceStatus;
  let seenAt = new Date();

  if (payload.state === "online") {
    seenAt = observedAt(payload);
    const fresh = Date.now() - seenAt.getTime() < STALE_AFTER_MS;
    if (!fresh) {
      log.info("retained online is stale, recording offline", {
        deviceId,
        observedAt: seenAt.toISOString(),
      });
    }
    recorded = fresh ? DeviceStatus.ONLINE : DeviceStatus.OFFLINE;
    await prisma.device.update({
      where: { deviceId },
      data: {
        status: recorded,
        lastSeenAt: seenAt,
        currentSessionId: sessionId,
        hostname: payload.os?.hostname ?? undefined,
        osName: payload.os?.distro ?? undefined,
        osVersion: payload.os?.version ?? undefined,
        kernel: payload.os?.kernel ?? undefined,
        arch: payload.os?.arch ?? undefined,
        agentVersion: payload.agent_version ?? undefined,
      },
    });
    // Even a stale retained `online` proves the broker accepted that password.
    await confirmCredentialFromStatus(device, payload.credential_id);
  } else {
    // Drop a will belonging to a session that has already been superseded.
    if (
      sessionId &&
      device.currentSessionId &&
      sessionId !== device.currentSessionId
    ) {
      log.info("ignoring stale LWT from superseded session", {
        deviceId,
        sessionId,
      });
      return;
    }
    recorded = DeviceStatus.OFFLINE;
    await prisma.device.update({
      where: { deviceId },
      data: { status: DeviceStatus.OFFLINE, lastSeenAt: seenAt },
    });
  }

  await publish(deviceChannel(deviceId), {
    type: "device.status",
    deviceId,
    status: recorded === DeviceStatus.ONLINE ? "ONLINE" : "OFFLINE",
    lastSeenAt: seenAt.toISOString(),
  });

  // Only a fresh `online` is a live agent. A stale retained one stops here:
  // there is no session to push groups to, and its metrics describe a moment
  // long past — stored under a fresh timestamp they would show up as the
  // device's current load.
  if (recorded !== DeviceStatus.ONLINE) return;

  // Re-assert broadcast group membership on every connect.
  //
  // Changing a device's group makes the broker kick it (dynsec drops clients
  // it modifies), so an update_groups published at that moment is lost — the
  // session is clean, nothing queues. Pushing on connect makes the agent's
  // subscriptions converge on the database no matter how it got out of step.
  //
  // Only the agent's on-connect `online` carries OS facts; heartbeats do not.
  // session_id cannot tell them apart, since it is fixed for the process and
  // survives a reconnect, which is exactly when the push matters.
  // First: an agent without the command-signing key refuses everything
  // below. Heartbeats carry the key id too, so a rotated key reaches agents
  // that stay connected.
  await pushCommandKeyIfNeeded(deviceId, payload.command_key, payload.capabilities, {
    onConnect: Boolean(payload.os),
  });

  if (payload.os) {
    await pushGroups(deviceId, device.groupId ? [device.groupId] : []);
    // Agents that report integrity understand update_pins; older ones do not.
    if (payload.integrity) {
      await pushPinsIfNeeded(deviceId, payload.integrity.tls_pins);
    }
  }

  // Keep the inventory fresh without a separate poller: a live device is
  // asked when its facts are older than FACTS_MAX_AGE_MS.
  await requestFactsIfDue(device);

  // Heartbeats carry a resource sample; persist and fan it out.
  if (payload.metrics) {
    const m = payload.metrics;
    // When the sample was taken, matching lastSeenAt. At most STALE_AFTER_MS
    // in the past; retention upserts buckets, so a sample landing in an
    // already-rolled hour is folded in on the next run.
    const recordedAt = seenAt;
    await prisma.deviceMetric.create({
      data: {
        deviceId: device.id,
        cpuPercent: m.cpu_percent,
        memPercent: m.mem_percent,
        memTotalKb: BigInt(Math.round(m.mem_total_kb)),
        memUsedKb: BigInt(Math.round(m.mem_used_kb)),
        diskPercent: m.disk_percent,
        diskTotalKb: BigInt(Math.round(m.disk_total_kb)),
        diskUsedKb: BigInt(Math.round(m.disk_used_kb)),
        load1: m.load1,
        load5: m.load5,
        load15: m.load15,
        uptimeSec: BigInt(Math.round(m.uptime_sec)),
        processes: m.processes,
        recordedAt,
      },
    });

    await publish(deviceChannel(deviceId), {
      type: "device.metrics",
      deviceId,
      cpuPercent: m.cpu_percent,
      memPercent: m.mem_percent,
      diskPercent: m.disk_percent,
      load1: m.load1,
      uptimeSec: m.uptime_sec,
      processes: m.processes,
      recordedAt: recordedAt.toISOString(),
    });
  }
}

async function pushGroups(deviceId: string, groups: string[]) {
  try {
    const { publishCommand } = await import(
      "@/server/infrastructure/mqtt/publisher"
    );
    const { randomUUID } = await import("node:crypto");
    await publishCommand(topics.command(deviceId), {
      v: PROTOCOL_VERSION,
      id: `${GROUPS_ID_PREFIX}${randomUUID()}`,
      type: "update_groups",
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      groups,
    });
  } catch (err) {
    log.warn("could not push group membership", {
      deviceId,
      error: String(err),
    });
  }
}

/** Per-command bound on stored live chunks; see output-budget.ts. */
const outputBudget = new OutputBudget(async (commandId) => {
  const [row] = await prisma.$queryRaw<{ bytes: bigint; chunks: number; capped: boolean }[]>`
    SELECT COALESCE(SUM(octet_length(chunk)), 0)::bigint AS bytes,
           COUNT(*)::int AS chunks,
           COALESCE(BOOL_OR(seq = ${OUTPUT_TRUNCATED_SEQ}), false) AS capped
      FROM command_output
     WHERE command_id = ${commandId}`;
  return {
    bytes: Number(row?.bytes ?? 0),
    chunks: row?.chunks ?? 0,
    capped: row?.capped ?? false,
  };
});

const TRUNCATED_NOTICE =
  `\n[live output truncated by the server after ${OUTPUT_CHUNK_LIMITS.bytes / 1024} KiB or ` +
  `${OUTPUT_CHUNK_LIMITS.chunks} chunks; the final result keeps the agent's capped output]\n`;

const STREAM_MAP = {
  stdout: OutputStream.STDOUT,
  stderr: OutputStream.STDERR,
} as const;

export async function handleResult(deviceId: string, raw: Buffer) {
  let payload: ResultPayload;
  try {
    payload = resultPayloadSchema.parse(JSON.parse(raw.toString()));
  } catch (err) {
    log.warn("invalid result payload", { deviceId, error: String(err) });
    return;
  }

  // Log reads have no history row and their content is never stored: relay
  // the answer to the request waiting on Redis, and nothing else.
  if (isLogsRequestId(payload.id)) {
    await relayLogsResult(deviceId, payload);
    return;
  }

  // Group membership pushes are fire-and-forget; only a failure is news.
  if (payload.id.startsWith(GROUPS_ID_PREFIX)) {
    if (payload.kind === "result" && payload.status !== "completed") {
      log.warn("device rejected group membership update", {
        deviceId,
        error: payload.error,
      });
    }
    return;
  }

  // Key deliveries are re-sent until held; a refusal means the certificate
  // does not fit the release key the agent was built with.
  if (payload.id.startsWith(COMMAND_KEY_ID_PREFIX)) {
    if (payload.kind === "result" && payload.status !== "completed") {
      log.error("device refused the command-signing certificate", { deviceId, error: payload.error });
    }
    return;
  }

  // Pin pushes are re-sent on every connect until held; a refusal is news.
  if (payload.id.startsWith(PINS_ID_PREFIX)) {
    if (payload.kind === "result" && payload.status !== "completed") {
      log.warn("device refused TLS pin set", { deviceId, error: payload.error });
    }
    return;
  }

  // A terminal's pty_open has no history row; the session record is its trail.
  if (isTerminalCommandId(payload.id)) {
    if (payload.kind === "result") {
      await handleOpenResult(deviceId, payload.id, payload.status, payload.error ?? undefined);
    }
    return;
  }

  // Credential rotations carry a password and have no history row.
  if (isCredentialRotationId(payload.id)) {
    await handleCredentialRotationResult(deviceId, payload);
    return;
  }

  // Inventory collections are not user commands and have no history row.
  if (isFactsRequestId(payload.id)) {
    if (payload.kind !== "result") return;
    if (payload.facts) {
      await storeFacts(deviceId, payload.facts);
    } else {
      // An agent older than collect_facts support answers `rejected`.
      log.info("device returned no inventory", {
        deviceId,
        status: payload.status,
        error: payload.error,
      });
    }
    return;
  }

  const command = await prisma.command.findUnique({
    where: { id: payload.id },
    select: { id: true, deviceId: true, device: { select: { deviceId: true } } },
  });
  if (!command) {
    log.warn("result for unknown command", { commandId: payload.id, deviceId });
    return;
  }
  // A device may only report on its own commands.
  if (command.device.deviceId !== deviceId) {
    log.error("device reported a result for another device's command", {
      deviceId,
      commandId: payload.id,
    });
    return;
  }

  if (payload.kind === "accepted") {
    const running = payload.status !== "queued";
    if (running) {
      // Messages are handled concurrently and MQTT does not guarantee order,
      // so a late "running" must never clobber a terminal status.
      await prisma.command.updateMany({
        where: {
          id: payload.id,
          status: { in: [CommandStatus.PENDING, CommandStatus.DISPATCHED] },
        },
        data: { status: CommandStatus.RUNNING, startedAt: new Date() },
      });
    }
    await publish(deviceChannel(deviceId), {
      type: "command.accepted",
      commandId: payload.id,
      deviceId,
      status: running ? "running" : "queued",
    });
    return;
  }

  if (payload.kind === "chunk") {
    const seq = payload.seq ?? 0;
    const data = payload.data ?? "";
    // The marker's slot is the server's, never an agent's.
    if (seq >= OUTPUT_TRUNCATED_SEQ) return;
    const bytes = Buffer.byteLength(data, "utf8");
    const verdict = await outputBudget.reserve(payload.id, bytes);
    if (verdict === "drop") return;
    if (verdict === "truncate") {
      log.warn("command output over the live chunk limit; dropping the rest", {
        deviceId,
        commandId: payload.id,
      });
      // Idempotent like a chunk: the marker has a fixed seq.
      await insertChunk(payload.id, command.deviceId, OUTPUT_TRUNCATED_SEQ, OutputStream.SYSTEM, TRUNCATED_NOTICE);
      await publish(deviceChannel(deviceId), {
        type: "command.chunk",
        commandId: payload.id,
        deviceId,
        stream: "stderr",
        seq: OUTPUT_TRUNCATED_SEQ,
        data: TRUNCATED_NOTICE,
      });
      return;
    }
    const stream = STREAM_MAP[payload.stream ?? "stdout"];
    const inserted = await insertChunk(payload.id, command.deviceId, seq, stream, data);
    if (!inserted) {
      // A redelivery: its bytes are already counted under the first copy.
      outputBudget.refund(payload.id, bytes);
    }
    await publish(deviceChannel(deviceId), {
      type: "command.chunk",
      commandId: payload.id,
      deviceId,
      stream: payload.stream ?? "stdout",
      seq,
      data,
    });
    return;
  }

  // Terminal result.
  const status = mapStatus(payload.status);
  const finishedAt = payload.finished_at
    ? new Date(payload.finished_at)
    : new Date();

  // First real result wins. The agent spools results and replays them after a
  // reconnect or restart, so a result can arrive twice or long after the
  // reaper gave up. It may replace the reaper's TIMEOUT, which was only a
  // guess, but never another real result: a duplicate would otherwise re-run
  // the side effects below and could undo completeTransfer's checksum FAILED.
  const { count } = await prisma.command.updateMany({
    where: {
      id: payload.id,
      OR: [
        {
          status: {
            in: [CommandStatus.PENDING, CommandStatus.DISPATCHED, CommandStatus.RUNNING],
          },
        },
        { status: CommandStatus.TIMEOUT, error: REAPER_TIMEOUT_ERROR },
      ],
    },
    data: {
      status,
      exitCode: payload.exit_code ?? null,
      stdout: payload.stdout ?? null,
      stderr: payload.stderr ?? null,
      truncated: payload.truncated ?? false,
      error: payload.error ?? null,
      durationMs: payload.duration_ms ?? null,
      startedAt: payload.started_at ? new Date(payload.started_at) : undefined,
      finishedAt,
    },
  });
  if (count === 0) {
    log.info("ignoring duplicate or superseded result", {
      commandId: payload.id,
      deviceId,
      status: payload.status,
    });
    return;
  }

  outputBudget.forget(payload.id);

  await publish(deviceChannel(deviceId), {
    type: "command.result",
    commandId: payload.id,
    deviceId,
    status,
    exitCode: payload.exit_code ?? null,
    stdout: payload.stdout ?? "",
    stderr: payload.stderr ?? "",
    truncated: payload.truncated ?? false,
    durationMs: payload.duration_ms ?? null,
    error: payload.error ?? null,
  });

  // file_get / file_put: settle the transfer record and verify the digest.
  await completeTransfer(deviceId, payload);

  // Patch runs: re-collect the inventory so update counts and the reboot
  // flag reflect what was installed.
  await refreshFactsAfterPatch(deviceId, payload.id);
  // Firewall changes: likewise, so the firewall tab shows the new state.
  await refreshFactsAfterFirewall(deviceId, payload.id);
  // SSH key and account changes: likewise, for the Access tab.
  await refreshFactsAfterHostAccess(deviceId, payload.id);
}

/**
 * QoS 1 is at-least-once, so writes must be idempotent. `upsert` still races
 * against a concurrent insert of the same key, so the unique violation is
 * treated as success rather than retried. Returns false for a duplicate.
 */
async function insertChunk(
  commandId: string,
  internalDeviceId: string,
  seq: number,
  stream: OutputStream,
  chunk: string,
): Promise<boolean> {
  try {
    await prisma.commandOutput.create({
      data: { commandId, deviceId: internalDeviceId, seq, stream, chunk },
    });
    return true;
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      return false;
    }
    throw err;
  }
}

function mapStatus(status?: string): CommandStatus {
  switch (status) {
    case "completed":
      return CommandStatus.SUCCEEDED;
    case "failed":
    case "rejected":
      return CommandStatus.FAILED;
    case "timeout":
      return CommandStatus.TIMEOUT;
    case "canceled":
      return CommandStatus.CANCELED;
    case "running":
      return CommandStatus.RUNNING;
    default:
      return CommandStatus.SUCCEEDED;
  }
}
