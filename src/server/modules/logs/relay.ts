import "server-only";
import { LOGS_ID_PREFIX, logFrameSchema, type LogFrame, type ResultPayload } from "@/lib/protocol";
import { publishJson, redis } from "@/server/infrastructure/events/bus";
import { logger } from "@/server/infrastructure/logger/logger";

/**
 * The worker's half of remote logs: it relays log_query results and follow
 * frames from the broker to the request waiting on Redis. Nothing is written
 * to Postgres and nothing of the content is logged; only results and frames
 * the server is actually waiting for, from the device it asked, go through.
 *
 * Kept free of the MQTT publisher so the worker's ingest path stays small.
 */

const log = logger.child({ module: "logs-relay" });

export const isLogsRequestId = (id: string) => id.startsWith(LOGS_ID_PREFIX);

/** Where the worker sends a log_query / log_follow result. */
export const logsReplyChannel = (requestId: string) => `zenstier:logs:reply:${requestId}`;
/** One follow session's frames. */
export const logsFollowChannel = (sessionId: string) => `zenstier:logs:follow:${sessionId}`;
/** Request id → device id, while a request waits for its answer. */
export const logsPendingKey = (requestId: string) => `zenstier:logs:pending:${requestId}`;
/** Follow session id → device id, while the session is open. */
export const logsSessionKey = (sessionId: string) => `zenstier:logs:session:${sessionId}`;

/** What the worker publishes on the reply channel. */
export interface LogsReply {
  result: ResultPayload;
}

export async function relayLogsResult(deviceId: string, payload: ResultPayload): Promise<void> {
  if (payload.kind !== "result") return; // "accepted" carries nothing
  const expected = await redis().get(logsPendingKey(payload.id));
  if (expected !== deviceId) {
    // Late (the request gave up) or from a device that was never asked.
    log.info("log result nobody is waiting for", { deviceId, late: expected === null });
    return;
  }
  const reply: LogsReply = { result: payload };
  await publishJson(logsReplyChannel(payload.id), reply);
}

export async function relayLogsFrame(deviceId: string, sessionId: string, raw: Buffer): Promise<void> {
  const expected = await redis().get(logsSessionKey(sessionId));
  if (expected !== deviceId) return; // closed, or another device's session id
  let frame: LogFrame;
  try {
    frame = logFrameSchema.parse(JSON.parse(raw.toString("utf8")));
  } catch {
    log.warn("invalid log frame", { deviceId });
    return;
  }
  await publishJson(logsFollowChannel(sessionId), frame);
}
