import "server-only";
import { z } from "zod";
import { redis } from "@/server/infrastructure/events/bus";
import { logger } from "@/server/infrastructure/logger/logger";

/**
 * Worker liveness, published for the metrics endpoint.
 *
 * The worker is a separate process, so the web process cannot inspect it. The
 * worker instead writes a small JSON snapshot to Redis every 15s with a 60s
 * TTL; the metrics route reads it back and reports the worker down when the
 * key is missing or older than HEARTBEAT_STALE_MS.
 */

const log = logger.child({ module: "worker-heartbeat" });

export const WORKER_HEARTBEAT_KEY = "zenstier:worker:heartbeat";
const HEARTBEAT_INTERVAL_MS = 15_000;
const HEARTBEAT_TTL_SECONDS = 60;
/** Three missed beats. */
export const HEARTBEAT_STALE_MS = 45_000;

export const WORKER_TIMERS = [
  "reaper",
  "retention",
  "scheduler",
  "alerts",
  "audit_sinks",
  "compliance",
  "file_pruner",
  "rollouts",
  "credential_rotation",
  "ip_policy_sync",
  "broker_orphans",
  "ai_retention",
  "telegram_gateway",
  "ai_automation",
  "vuln_scan",
] as const;
export type WorkerTimer = (typeof WORKER_TIMERS)[number];

const heartbeatSchema = z.object({
  v: z.literal(1),
  /** Epoch milliseconds of this beat. */
  at: z.number(),
  startedAt: z.number(),
  mqttConnected: z.boolean(),
  /** Epoch milliseconds each timer's job last completed without throwing. */
  timers: z.record(z.string(), z.number()),
});
export type WorkerHeartbeat = z.infer<typeof heartbeatSchema>;

const startedAt = Date.now();
const lastRun: Partial<Record<WorkerTimer, number>> = {};

/**
 * Wraps a timer's job so a successful run is recorded. A job that throws is
 * not recorded, so a timer failing on every tick shows as stuck.
 */
export function timed<T>(name: WorkerTimer, job: () => Promise<T>): () => Promise<T> {
  return async () => {
    const result = await job();
    lastRun[name] = Date.now();
    return result;
  };
}

/** Starts beating immediately. Returns a function that stops it. */
export function startWorkerHeartbeat(isMqttConnected: () => boolean): () => void {
  const beat = () => {
    const client = redis();
    // ioredis queues commands while disconnected; a backlog of stale beats
    // flushed on reconnect is useless, so skip them instead.
    if (client.status !== "ready") return;
    const payload: WorkerHeartbeat = {
      v: 1,
      at: Date.now(),
      startedAt,
      mqttConnected: isMqttConnected(),
      timers: { ...lastRun },
    };
    client
      .set(WORKER_HEARTBEAT_KEY, JSON.stringify(payload), "EX", HEARTBEAT_TTL_SECONDS)
      .catch((err) => log.warn("heartbeat write failed", { error: String(err) }));
  };
  beat();
  const timer = setInterval(beat, HEARTBEAT_INTERVAL_MS);
  return () => clearInterval(timer);
}

/** Null when the key is absent or unparseable. Redis errors propagate. */
export async function readWorkerHeartbeat(): Promise<WorkerHeartbeat | null> {
  const raw = await redis().get(WORKER_HEARTBEAT_KEY);
  if (!raw) return null;
  try {
    const parsed = heartbeatSchema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}
