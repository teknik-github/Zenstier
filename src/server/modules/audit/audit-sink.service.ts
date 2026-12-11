import "server-only";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { AuditAction } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  BlockedUrlError,
  assertPublicUrl,
  safeFetch,
} from "@/server/infrastructure/net/safe-fetch";
import { readAuditPage, serializeAudit, type AuditEvent } from "./audit-log";

/**
 * Streams each team's audit log to its configured sinks (an HTTPS endpoint on
 * a SIEM or log collector), as HMAC-signed JSON batches.
 *
 * Delivery guarantees, documented in INSTALL.md:
 *
 *  - At-least-once. A sink's cursor is the (createdAt, id) of the last row a
 *    receiver acknowledged with 2xx, and it is written only after that 2xx. A
 *    crash between the POST and the cursor write re-sends the batch, so
 *    receivers deduplicate on the event id.
 *  - Never skips. Rows are only sent once they are SETTLE_MS old. Audit rows
 *    are written in short transactions, so a row stamped earlier than that
 *    has either committed or rolled back by the time it is read; without the
 *    delay, a slow transaction could commit a row behind the cursor after a
 *    newer row had already been sent.
 */

const log = logger.child({ module: "audit-sinks" });

export const SINK_SECRET_PREFIX = "zst_sink_";
/** Events per POST. Keeps a request comfortably under common body limits. */
export const SINK_BATCH_SIZE = 100;
/** Batches per sink per tick, so one sink catching up cannot starve the rest. */
const MAX_BATCHES_PER_TICK = 20;
const SETTLE_MS = 30_000;
const DELIVERY_TIMEOUT_MS = 10_000;
const BACKOFF_BASE_MS = 30_000;
const BACKOFF_MAX_MS = 60 * 60_000;
const MAX_SINKS_PER_TEAM = 5;

export const SIGNATURE_HEADER = "X-Zenstier-Signature";
export const TIMESTAMP_HEADER = "X-Zenstier-Timestamp";

export class AuditSinkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuditSinkError";
  }
}

/** Everything the dashboard may see. The secret is deliberately absent. */
export function listSinks(teamId: string) {
  return prisma.auditSink.findMany({
    where: { teamId },
    orderBy: { createdAt: "asc" },
    select: {
      id: true,
      name: true,
      url: true,
      enabled: true,
      cursorAt: true,
      deliveredCount: true,
      lastAttemptAt: true,
      lastSuccessAt: true,
      lastError: true,
      consecutiveFailures: true,
      nextAttemptAt: true,
      createdAt: true,
    },
  });
}

function newSecret(): string {
  return `${SINK_SECRET_PREFIX}${randomBytes(32).toString("base64url")}`;
}

async function validateUrl(raw: string): Promise<string> {
  let url: URL;
  try {
    url = await assertPublicUrl(raw);
  } catch (err) {
    throw new AuditSinkError(
      err instanceof BlockedUrlError ? err.message : "That URL could not be validated",
    );
  }
  // The audit trail names people, hosts and the commands they ran; it does not
  // cross the network in clear text. Plain http is allowed only alongside
  // ALLOW_PRIVATE_WEBHOOKS, for a collector on the operator's own LAN.
  if (url.protocol !== "https:" && !env.ALLOW_PRIVATE_WEBHOOKS) {
    throw new AuditSinkError("The endpoint must use https://");
  }
  return url.toString();
}

async function findSink(teamId: string, sinkId: string) {
  // Scoped to the team: another team's sink id simply matches nothing.
  const sink = await prisma.auditSink.findFirst({ where: { id: sinkId, teamId } });
  if (!sink) throw new AuditSinkError("Sink not found");
  return sink;
}

export async function createSink(
  userId: string,
  teamId: string,
  input: { name: string; url: string; includeHistory: boolean },
): Promise<{ id: string; secret: string }> {
  const name = input.name.trim();
  if (!name) throw new AuditSinkError("Name is required");
  const url = await validateUrl(input.url.trim());

  const count = await prisma.auditSink.count({ where: { teamId } });
  if (count >= MAX_SINKS_PER_TEAM) {
    throw new AuditSinkError(`A team can have at most ${MAX_SINKS_PER_TEAM} sinks`);
  }

  const secret = newSecret();
  const sink = await prisma.$transaction(async (tx) => {
    const created = await tx.auditSink.create({
      data: {
        teamId,
        name,
        url,
        secret,
        // "From now" starts at creation; history starts before the first row.
        cursorAt: input.includeHistory ? new Date(0) : new Date(),
      },
    });
    await tx.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.AUDIT_SINK_CREATED,
        targetType: "audit_sink",
        targetId: created.id,
        metadata: { name, host: new URL(url).host, includeHistory: input.includeHistory },
      },
    });
    return created;
  });

  log.info("audit sink created", { teamId, sinkId: sink.id });
  return { id: sink.id, secret };
}

export async function setSinkEnabled(
  userId: string,
  teamId: string,
  sinkId: string,
  enabled: boolean,
) {
  const sink = await findSink(teamId, sinkId);
  await prisma.$transaction([
    prisma.auditSink.update({
      where: { id: sink.id },
      // Resuming retries straight away rather than waiting out the backoff.
      data: enabled ? { enabled, nextAttemptAt: null, consecutiveFailures: 0 } : { enabled },
    }),
    prisma.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.AUDIT_SINK_UPDATED,
        targetType: "audit_sink",
        targetId: sink.id,
        metadata: { name: sink.name, change: enabled ? "resumed" : "paused" },
      },
    }),
  ]);
}

/** Issues a new secret. The old one stops validating immediately. */
export async function rotateSinkSecret(
  userId: string,
  teamId: string,
  sinkId: string,
): Promise<string> {
  const sink = await findSink(teamId, sinkId);
  const secret = newSecret();
  await prisma.$transaction([
    prisma.auditSink.update({ where: { id: sink.id }, data: { secret } }),
    prisma.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.AUDIT_SINK_UPDATED,
        targetType: "audit_sink",
        targetId: sink.id,
        metadata: { name: sink.name, change: "secret rotated" },
      },
    }),
  ]);
  return secret;
}

export async function deleteSink(userId: string, teamId: string, sinkId: string) {
  const sink = await findSink(teamId, sinkId);
  await prisma.$transaction([
    prisma.auditSink.delete({ where: { id: sink.id } }),
    prisma.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.AUDIT_SINK_DELETED,
        targetType: "audit_sink",
        targetId: sink.id,
        metadata: { name: sink.name },
      },
    }),
  ]);
}

// ── Wire format ────────────────────────────────────────────────────────────

/**
 * `v1=` + hex HMAC-SHA256 of `"{timestamp}.{body}"`, keyed with the sink
 * secret's UTF-8 bytes. Binding the timestamp into the MAC is what lets a
 * receiver reject a captured request replayed later.
 */
export function signBody(secret: string, timestamp: number, body: string): string {
  const mac = createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
  return `v1=${mac}`;
}

type PostResult = { ok: true } | { ok: false; error: string };

async function post(
  sink: { url: string; secret: string },
  team: { id: string; name: string },
  type: "audit.batch" | "audit.test",
  events: AuditEvent[],
): Promise<PostResult> {
  const deliveryId = randomUUID();
  const body = JSON.stringify({
    type,
    version: 1,
    deliveryId,
    sentAt: new Date().toISOString(),
    team: { id: team.id, name: team.name },
    events,
  });
  const timestamp = Math.floor(Date.now() / 1000);

  let response: Response;
  try {
    response = await safeFetch(sink.url, {
      method: "POST",
      timeoutMs: DELIVERY_TIMEOUT_MS,
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "Zenstier-Audit/1",
        "X-Zenstier-Event": type,
        "X-Zenstier-Delivery": deliveryId,
        [TIMESTAMP_HEADER]: String(timestamp),
        [SIGNATURE_HEADER]: signBody(sink.secret, timestamp, body),
      },
      body,
    });
  } catch (err) {
    if (err instanceof BlockedUrlError) return { ok: false, error: err.message };
    if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
      return { ok: false, error: `timed out after ${DELIVERY_TIMEOUT_MS / 1000}s` };
    }
    return { ok: false, error: "could not connect to the endpoint" };
  }
  // Nothing in the response is used; release the connection.
  await response.body?.cancel().catch(() => {});

  if (response.ok) return { ok: true };
  // Coarse on purpose, as for alert webhooks: the exact status of an arbitrary
  // URL is a port-scanner primitive. The receiver's own logs have the detail.
  if (response.status >= 300 && response.status < 400) {
    return { ok: false, error: "the endpoint redirected; redirects are not followed" };
  }
  return {
    ok: false,
    error: `the endpoint rejected the batch (HTTP ${Math.floor(response.status / 100)}xx)`,
  };
}

/** Sends one synthetic event, so a receiver can be checked before relying on it. */
export async function sendTestEvent(
  user: { id: string; email: string; name: string | null },
  teamId: string,
  sinkId: string,
): Promise<string> {
  const sink = await findSink(teamId, sinkId);
  const team = await prisma.team.findUniqueOrThrow({
    where: { id: teamId },
    select: { id: true, name: true },
  });
  const now = new Date().toISOString();
  const result = await post(sink, team, "audit.test", [
    {
      id: `test-${randomUUID()}`,
      time: now,
      action: "AUDIT_SINK_TEST",
      summary: "Test event",
      detail: `Test delivery to ${sink.name}`,
      actor: { id: user.id, email: user.email, name: user.name },
      target: { type: "audit_sink", id: sink.id },
      metadata: null,
      ipAddress: null,
      userAgent: null,
    },
  ]);
  if (!result.ok) return `failed: ${result.error}`;

  // A receiver that was failing is evidently back: skip the rest of the
  // backoff so the backlog drains on the next tick.
  if (sink.enabled && sink.nextAttemptAt) {
    await prisma.auditSink.update({ where: { id: sink.id }, data: { nextAttemptAt: null } });
  }
  return "delivered";
}

// ── Worker ─────────────────────────────────────────────────────────────────

function backoffMs(failures: number): number {
  return Math.min(BACKOFF_BASE_MS * 2 ** Math.max(0, failures - 1), BACKOFF_MAX_MS);
}

type DueSink = Awaited<ReturnType<typeof dueSinks>>[number];

function dueSinks(now: Date) {
  return prisma.auditSink.findMany({
    where: {
      enabled: true,
      OR: [{ nextAttemptAt: null }, { nextAttemptAt: { lte: now } }],
    },
    include: { team: { select: { id: true, name: true } } },
  });
}

async function deliverSink(sink: DueSink, now: Date): Promise<number> {
  const settled = new Date(now.getTime() - SETTLE_MS);
  let cursor = { at: sink.cursorAt, id: sink.cursorId };
  let sent = 0;

  for (let i = 0; i < MAX_BATCHES_PER_TICK; i++) {
    const rows = await readAuditPage(
      sink.teamId,
      { to: settled },
      { after: cursor, order: "asc", limit: SINK_BATCH_SIZE },
    );
    if (rows.length === 0) break;

    const result = await post(sink, sink.team, "audit.batch", rows.map(serializeAudit));
    const attemptAt = new Date();
    if (!result.ok) {
      const failures = sink.consecutiveFailures + 1;
      await prisma.auditSink.update({
        where: { id: sink.id },
        data: {
          lastAttemptAt: attemptAt,
          lastError: result.error,
          consecutiveFailures: failures,
          nextAttemptAt: new Date(attemptAt.getTime() + backoffMs(failures)),
        },
      });
      log.warn("audit sink delivery failed", {
        sinkId: sink.id,
        failures,
        error: result.error,
      });
      return sent;
    }

    const last = rows[rows.length - 1]!;
    // Conditional on the cursor we read: if a second worker delivered the same
    // batch meanwhile, or the sink was deleted, stop rather than move it twice.
    const moved = await prisma.auditSink.updateMany({
      where: { id: sink.id, cursorAt: cursor.at, cursorId: cursor.id },
      data: {
        cursorAt: last.createdAt,
        cursorId: last.id,
        deliveredCount: { increment: rows.length },
        lastAttemptAt: attemptAt,
        lastSuccessAt: attemptAt,
        lastError: null,
        consecutiveFailures: 0,
        nextAttemptAt: null,
      },
    });
    if (moved.count === 0) break;
    sink.consecutiveFailures = 0;
    cursor = { at: last.createdAt, id: last.id };
    sent += rows.length;
    if (rows.length < SINK_BATCH_SIZE) break;
  }
  return sent;
}

let running = false;

/** One worker tick: pushes every due sink forward. Returns events delivered. */
export async function deliverAuditSinks(now: Date = new Date()): Promise<number> {
  // A slow endpoint can outlast the interval; never run two passes at once.
  if (running) return 0;
  running = true;
  try {
    const sinks = await dueSinks(now);
    const results = await Promise.allSettled(sinks.map((s) => deliverSink(s, now)));
    let total = 0;
    results.forEach((r, i) => {
      if (r.status === "fulfilled") total += r.value;
      else log.error("audit sink pass failed", { sinkId: sinks[i]!.id, error: String(r.reason) });
    });
    return total;
  } finally {
    running = false;
  }
}
