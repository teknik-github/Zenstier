import "server-only";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { AuditAction, DeviceStatus } from "@/generated/prisma/enums";
import {
  LOGS_ID_PREFIX,
  PROTOCOL_VERSION,
  logRequestSchema,
  logTopics,
  topics,
  type CommandPayload,
  type LogEntry,
  type LogFrame,
  type LogRequest,
  type LogResult,
  type ResultPayload,
} from "@/lib/protocol";
import { prisma } from "@/server/infrastructure/db/prisma";
import { redis, subscribeJson } from "@/server/infrastructure/events/bus";
import { logger } from "@/server/infrastructure/logger/logger";
import { publishCommand } from "@/server/infrastructure/mqtt/publisher";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import {
  logsFollowChannel,
  logsPendingKey,
  logsReplyChannel,
  logsSessionKey,
  type LogsReply,
} from "./relay";

/**
 * Remote logs: read-only journal and /var/log reads on a device, for the
 * dashboard and the AI assistant's read_logs tool.
 *
 * - Permission: `device:read_logs`, read fresh from the member's role on
 *   every call. AI calls additionally need the team's `aiLogAccess` switch.
 *   A role with a command allowlist may read logs: the request is a fixed,
 *   validated read (never a command or a path outside /var/log), so it
 *   cannot escape the allowlist the way a shell or a file transfer can; the
 *   permission is the gate for what logs reveal.
 * - Content never touches Postgres, the audit log or the app log. A query's
 *   result travels agent → broker → worker → Redis pub/sub → this request;
 *   the audit row records who read which device with which filters.
 * - Every request is re-validated by the agent (internal/logs).
 */

const log = logger.child({ module: "logs" });

/** How long a query waits for the device (the agent gives up at 25s). */
export const LOGS_REPLY_TIMEOUT_MS = 30_000;
/** Follow keepalive; the agent ends a follow after 90s without one. */
export const LOGS_KEEPALIVE_MS = 30_000;
const FOLLOW_IDLE_SEC = 90;
/** A live view's total lifetime; the agent's hard cap is an hour. */
export const FOLLOW_MAX_SEC = 30 * 60;
const MAX_FOLLOWS_PER_USER = 4;
const QUERIES_PER_MINUTE = 30;

export class LogsError extends Error {
  constructor(
    message: string,
    readonly status = 400,
    readonly code:
      | "invalid"
      | "forbidden"
      | "not_found"
      | "offline"
      | "rate_limited"
      | "busy"
      | "timeout"
      | "agent_too_old"
      | "unavailable"
      | "failed" = "invalid",
  ) {
    super(message);
    this.name = "LogsError";
  }
}

export interface LogsActor {
  userId: string;
  teamId: string;
}

/** Who asked, for the audit row. AI reads are always attributed to the human. */
export type LogsVia = { via: "web" } | { via: "ai"; aiSessionId: string; channel: string };

/** The request fields a caller may set; the server adds the follow fields. */
export const logRequestInputSchema = z.record(z.string(), z.unknown());

const FOLLOW_ONLY = ["session_id", "idle_sec", "max_sec"] as const;

function parseRequest(raw: unknown, follow: boolean): LogRequest {
  const input = (raw && typeof raw === "object" ? { ...(raw as Record<string, unknown>) } : {}) as Record<string, unknown>;
  for (const k of FOLLOW_ONLY) delete input[k];
  // Unset optional fields arrive from forms as null or "".
  for (const [k, v] of Object.entries(input)) if (v === null || v === "") delete input[k];
  if (follow) Object.assign(input, { session_id: randomUUID(), idle_sec: FOLLOW_IDLE_SEC, max_sec: FOLLOW_MAX_SEC });
  const parsed = logRequestSchema.safeParse(input);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const where = issue?.path.length ? `${issue.path.join(".")}: ` : "";
    throw new LogsError(`${where}${issue?.message ?? "Invalid log request"}`, 400, "invalid");
  }
  return parsed.data;
}

/** device:read_logs from the role as it is now; AI reads also need the team switch. */
async function assertMayReadLogs(actor: LogsActor, via: LogsVia) {
  const membership = await prisma.teamMember.findFirst({
    where: { userId: actor.userId, teamId: actor.teamId },
    select: { role: { select: { permissions: true } }, team: { select: { aiLogAccess: true } } },
  });
  if (!membership || !membership.role.permissions.includes("device:read_logs")) {
    throw new LogsError("Your role cannot read device logs", 403, "forbidden");
  }
  if (via.via === "ai" && !membership.team.aiLogAccess) {
    throw new LogsError("Log access for the AI assistant is turned off for this team", 403, "forbidden");
  }
}

async function resolveDevice(teamId: string, publicDeviceId: string) {
  const device = await prisma.device.findFirst({
    where: { teamId, deviceId: publicDeviceId },
    select: { id: true, deviceId: true, name: true, status: true },
  });
  if (!device) throw new LogsError("Device not found", 404, "not_found");
  if (device.status !== DeviceStatus.ONLINE) throw new LogsError("Device is offline", 409, "offline");
  return device;
}

/** The filters of a request, for the audit row. Never any log content. */
export function auditFilters(req: LogRequest) {
  return {
    source: req.source,
    ...(req.units?.length ? { units: req.units } : {}),
    ...(req.since ? { since: req.since } : {}),
    ...(req.until ? { until: req.until } : {}),
    ...(req.priority !== undefined ? { priority: req.priority } : {}),
    ...(req.kernel ? { kernel: true } : {}),
    ...(req.boot ? { boot: req.boot } : {}),
    ...(req.filter ? { filter: req.filter, regex: req.regex === true } : {}),
    ...(req.path ? { path: req.path } : {}),
    ...(req.lines !== undefined ? { lines: req.lines } : {}),
  };
}

async function audit(
  actor: LogsActor,
  action: AuditAction,
  device: { deviceId: string; name: string },
  req: LogRequest,
  via: LogsVia,
  extra: Record<string, unknown> = {},
) {
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action,
      targetType: "device",
      targetId: device.deviceId,
      metadata: {
        deviceName: device.name,
        ...auditFilters(req),
        via: via.via,
        ...(via.via === "ai" ? { aiSessionId: via.aiSessionId, channel: via.channel } : {}),
        ...extra,
      },
    },
  });
}

const clip = (s: string, n = 300) => (s.length > n ? `${s.slice(0, n)}…` : s);

/** Turns a failed agent answer into an error a person can act on. */
export function failureFromResult(result: ResultPayload): LogsError {
  const message = clip(result.error ?? "");
  // Agents older than remote logs reject the type at validation.
  if (result.error_code === "unsupported_type" || /unsupported type "log_(query|follow)"/.test(result.error ?? "")) {
    return new LogsError("This device's agent is too old for remote logs; update the agent first", 422, "agent_too_old");
  }
  switch (result.error_code) {
    case "logs_unavailable":
      return new LogsError(message || "That log source is not available on this device", 422, "unavailable");
    case "agent_busy":
      return new LogsError(message || "The device is busy reading logs; try again", 429, "busy");
    case "invalid_command":
      return new LogsError(message || "The device refused the request", 400, "invalid");
    case "expired":
      return new LogsError("The request expired before the device received it", 504, "timeout");
    default:
      return new LogsError(`The device could not read its logs${message ? `: ${message}` : ""}`, 502, "failed");
  }
}

function command(id: string, deviceIssuer: string, type: "log_query" | "log_follow", req: LogRequest): CommandPayload {
  const issuedAt = new Date();
  return {
    v: PROTOCOL_VERSION,
    id,
    type,
    issued_at: issuedAt.toISOString(),
    expires_at: new Date(issuedAt.getTime() + 60_000).toISOString(),
    issued_by: deviceIssuer,
    command: "",
    stream: false,
    logs: req,
  };
}

/**
 * Sends a command and waits for its result on the reply channel. The
 * subscription is confirmed before the publish, and the pending key tells
 * the worker which device may answer.
 */
async function requestReply(deviceId: string, payload: CommandPayload, timeoutMs: number): Promise<ResultPayload> {
  const id = payload.id;
  await redis().set(logsPendingKey(id), deviceId, "PX", timeoutMs + 30_000);
  let settle: (r: ResultPayload) => void = () => {};
  const answered = new Promise<ResultPayload>((resolve) => (settle = resolve));
  let unsubscribe: (() => void) | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    unsubscribe = await subscribeJson<LogsReply>([logsReplyChannel(id)], (msg) => settle(msg.result));
    await publishCommand(topics.command(deviceId), payload);
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new LogsError(`The device did not answer within ${Math.round(timeoutMs / 1000)}s`, 504, "timeout")),
        timeoutMs,
      );
    });
    return await Promise.race([answered, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
    unsubscribe?.();
    await redis().del(logsPendingKey(id)).catch(() => {});
  }
}

export interface LogQueryOutcome {
  deviceId: string;
  deviceName: string;
  request: LogRequest;
  result: LogResult;
}

/** One bounded log query on a device. Audited before it is sent. */
export async function queryLogs(
  actor: LogsActor,
  publicDeviceId: string,
  raw: unknown,
  via: LogsVia,
  opts: { timeoutMs?: number } = {},
): Promise<LogQueryOutcome> {
  const req = parseRequest(raw, false);
  await assertMayReadLogs(actor, via);
  const device = await resolveDevice(actor.teamId, publicDeviceId);
  const wait = await consumeRateLimit(`logs:${actor.userId}`, QUERIES_PER_MINUTE, 60_000);
  if (wait > 0) throw new LogsError("Too many log queries; wait a moment", 429, "rate_limited");

  await audit(actor, AuditAction.DEVICE_LOGS_QUERIED, device, req, via);
  const result = await requestReply(
    device.deviceId,
    command(`${LOGS_ID_PREFIX}${randomUUID()}`, actor.userId, "log_query", req),
    opts.timeoutMs ?? LOGS_REPLY_TIMEOUT_MS,
  );
  if (result.status !== "completed") throw failureFromResult(result);
  if (!result.logs) throw new LogsError("The device sent a malformed answer", 502, "failed");
  log.info("log query answered", {
    deviceId: device.deviceId,
    userId: actor.userId,
    via: via.via,
    entries: result.logs.entries.length,
  });
  return { deviceId: device.deviceId, deviceName: device.name, request: req, result: result.logs };
}

// ── Live follow ─────────────────────────────────────────────────────────────

export type FollowEvent =
  | { type: "started"; sessionId: string; maxSec: number }
  | { type: "ready" }
  | { type: "lines"; seq: number; entries: LogEntry[]; dropped: number }
  | { type: "end"; reason: string }
  | { type: "error"; message: string; code: LogsError["code"] };

export interface FollowHandle {
  sessionId: string;
  /** Ends the session (idempotent); tells the agent unless it already ended. */
  stop(reason?: string): Promise<void>;
  /** Resolves once the session has ended for any reason. */
  done: Promise<void>;
}

const followsKey = (userId: string) => `zenstier:logs:follows:${userId}`;

/**
 * Starts a live tail. Events go to `emit` until the session ends: the caller
 * stopped it, the agent ended it (time limit, idle, disconnect), or the agent
 * refused it. The caller must call stop() when its client goes away.
 */
export async function startFollow(
  actor: LogsActor,
  publicDeviceId: string,
  raw: unknown,
  emit: (e: FollowEvent) => void,
): Promise<FollowHandle> {
  const req = parseRequest(raw, true);
  const via: LogsVia = { via: "web" };
  await assertMayReadLogs(actor, via);
  const device = await resolveDevice(actor.teamId, publicDeviceId);

  // At most a few live views per member, counted in Redis with an expiry so
  // a crashed web process does not hold slots for ever.
  const sessionId = req.session_id!;
  const now = Date.now();
  const key = followsKey(actor.userId);
  await redis().zremrangebyscore(key, 0, now);
  if ((await redis().zcard(key)) >= MAX_FOLLOWS_PER_USER) {
    throw new LogsError(`You already have ${MAX_FOLLOWS_PER_USER} live log views open; close one first`, 429, "busy");
  }
  await redis().zadd(key, now + LOGS_KEEPALIVE_MS * 4, sessionId);
  await redis().pexpire(key, LOGS_KEEPALIVE_MS * 4);

  await audit(actor, AuditAction.DEVICE_LOGS_FOLLOWED, device, req, via, { sessionId });

  const requestId = `${LOGS_ID_PREFIX}${sessionId}`;
  const ttl = LOGS_KEEPALIVE_MS * 4;
  await redis().set(logsSessionKey(sessionId), device.deviceId, "PX", ttl);
  await redis().set(logsPendingKey(requestId), device.deviceId, "PX", LOGS_REPLY_TIMEOUT_MS + 30_000);

  let ended = false;
  let agentEnded = false;
  let finish: () => void = () => {};
  const done = new Promise<void>((resolve) => (finish = resolve));
  const timers: { keepalive?: ReturnType<typeof setInterval>; ack?: ReturnType<typeof setTimeout> } = {};
  let unsubscribe: (() => void) | undefined;

  const stop = async (reason = "closed") => {
    if (ended) return;
    ended = true;
    if (timers.keepalive) clearInterval(timers.keepalive);
    if (timers.ack) clearTimeout(timers.ack);
    unsubscribe?.();
    if (!agentEnded) {
      await publishCommand(logTopics.in(device.deviceId, sessionId), { t: "c" }).catch(() => {});
    }
    await Promise.all([
      redis().del(logsSessionKey(sessionId), logsPendingKey(requestId)),
      redis().zrem(key, sessionId),
    ]).catch(() => {});
    log.info("log follow ended", { sessionId, deviceId: device.deviceId, reason });
    finish();
  };

  const onMessage = (msg: LogsReply | LogFrame) => {
    if (ended) return;
    if ("result" in msg) {
      if (timers.ack) clearTimeout(timers.ack);
      if (msg.result.status === "completed") {
        emit({ type: "ready" });
        return;
      }
      const err = failureFromResult(msg.result);
      agentEnded = true;
      emit({ type: "error", message: err.message, code: err.code });
      void stop("refused");
      return;
    }
    if (msg.t === "l") {
      emit({ type: "lines", seq: msg.seq, entries: msg.e, dropped: msg.dropped ?? 0 });
    } else {
      agentEnded = true;
      emit({ type: "end", reason: msg.reason ?? "ended" });
      void stop(msg.reason ?? "ended by agent");
    }
  };

  try {
    unsubscribe = await subscribeJson<LogsReply | LogFrame>(
      [logsReplyChannel(requestId), logsFollowChannel(sessionId)],
      onMessage,
    );
    emit({ type: "started", sessionId, maxSec: FOLLOW_MAX_SEC });
    await publishCommand(topics.command(device.deviceId), command(requestId, actor.userId, "log_follow", req));
  } catch (err) {
    await stop("failed to start");
    throw err;
  }

  timers.ack = setTimeout(() => {
    if (ended) return;
    emit({ type: "error", message: "The device did not start the live view in time", code: "timeout" });
    void stop("no acknowledgement");
  }, LOGS_REPLY_TIMEOUT_MS);

  timers.keepalive = setInterval(() => {
    if (ended) return;
    void (async () => {
      try {
        await publishCommand(logTopics.in(device.deviceId, sessionId), { t: "k" });
        await redis().pexpire(logsSessionKey(sessionId), ttl);
        await redis().zadd(key, Date.now() + ttl, sessionId);
        await redis().pexpire(key, ttl);
      } catch (err) {
        log.warn("log follow keepalive failed", { sessionId, error: String(err) });
      }
    })();
  }, LOGS_KEEPALIVE_MS);

  return { sessionId, stop, done };
}

// ── AI tool ─────────────────────────────────────────────────────────────────

/** Whether the team lets the assistant read logs (team:manage_settings). */
export async function aiLogAccessEnabled(teamId: string): Promise<boolean> {
  const team = await prisma.team.findUnique({ where: { id: teamId }, select: { aiLogAccess: true } });
  return team?.aiLogAccess === true;
}
