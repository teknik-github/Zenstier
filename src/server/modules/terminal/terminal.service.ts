import "server-only";
import { randomUUID } from "node:crypto";
import { Prisma } from "@/generated/prisma/client";
import { AuditAction, DeviceStatus } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { publishCommand } from "@/server/infrastructure/mqtt/publisher";
import { publish, terminalChannel } from "@/server/infrastructure/events/bus";
import { PROTOCOL_VERSION, ptyFrameSchema, topics } from "@/lib/protocol";
import {
  assertActionAllowed,
  CommandNotAllowedError,
  consumeTerminalGrant,
  holdActionIfRequired,
  type HeldForApproval,
} from "@/server/modules/approvals/approval.gate";

const log = logger.child({ module: "terminal" });

/** pty_open command ids, so the worker can route their results here. */
export const TERMINAL_ID_PREFIX = "pty-";
export const isTerminalCommandId = (id: string) => id.startsWith(TERMINAL_ID_PREFIX);

const MAX_PER_DEVICE = 4; // matches the agent's own limit
const MAX_PER_USER = 8;
/** Largest single input frame: a generous paste. */
export const MAX_INPUT_BYTES = 16 * 1024;
const ACTIVITY_WRITE_INTERVAL_MS = 30_000;

export class TerminalError extends Error {
  constructor(
    message: string,
    readonly status = 400,
  ) {
    super(message);
    this.name = "TerminalError";
  }
}

interface Actor {
  userId: string;
  teamId: string;
}

const idleMs = () => env.TERMINAL_IDLE_MINUTES * 60_000;
const maxMs = () => env.TERMINAL_MAX_HOURS * 3_600_000;

/**
 * Opens a root shell, or holds the request for a second member when the
 * team's approval policy covers terminals.
 *
 * Approval is just-in-time access, not a replay: an approved request leaves a
 * single-use grant for the requester on this device, which the next call here
 * spends. The approver never gets a shell.
 */
export async function openTerminal(
  actor: Actor,
  publicDeviceId: string,
  cols: number,
  rows: number,
  opts: { reason?: string } = {},
): Promise<{ sessionId: string } | { approval: HeldForApproval }> {
  const device = await prisma.device.findFirst({
    where: { teamId: actor.teamId, deviceId: publicDeviceId },
    select: { id: true, deviceId: true, name: true, status: true },
  });
  if (!device) throw new TerminalError("Device not found", 404);
  // A shell escapes any command allowlist, so restricted roles never get one.
  try {
    await assertActionAllowed(actor.userId, actor.teamId, "TERMINAL");
  } catch (err) {
    if (err instanceof CommandNotAllowedError) throw new TerminalError(err.message, 403);
    throw err;
  }

  // A live grant is spent only once the open can go ahead, so an offline
  // device or a full session table does not burn it.
  const grantId = await consumeTerminalGrantIfOpenable(actor, device);
  if (!grantId) {
    let held: HeldForApproval | null;
    try {
      held = await holdActionIfRequired(actor.userId, actor.teamId, "TERMINAL", {
        deviceId: device.deviceId,
        summary: `[terminal] open a shell on ${device.name}`,
        payload: { deviceId: device.deviceId, deviceName: device.name },
        reason: opts.reason,
      });
    } catch (err) {
      if (err instanceof CommandNotAllowedError) throw new TerminalError(err.message, 429);
      throw err;
    }
    if (held) return { approval: held };
    await assertOpenable(actor, device);
  }

  const sessionId = randomUUID();
  const issuedAt = new Date();
  await prisma.$transaction([
    prisma.terminalSession.create({
      data: { id: sessionId, teamId: actor.teamId, userId: actor.userId, deviceId: device.id, cols, rows },
    }),
    prisma.auditLog.create({
      data: {
        userId: actor.userId,
        teamId: actor.teamId,
        action: AuditAction.TERMINAL_OPENED,
        targetType: "device",
        targetId: device.deviceId,
        metadata: { sessionId, ...(grantId ? { approvalRequestId: grantId } : {}) },
      },
    }),
  ]);

  await publishCommand(topics.command(device.deviceId), {
    v: PROTOCOL_VERSION,
    id: `${TERMINAL_ID_PREFIX}${sessionId}`,
    type: "pty_open",
    issued_at: issuedAt.toISOString(),
    expires_at: new Date(issuedAt.getTime() + 60_000).toISOString(),
    issued_by: actor.userId,
    pty: {
      session_id: sessionId,
      cols,
      rows,
      idle_sec: idleMs() / 1000,
      max_sec: maxMs() / 1000,
    },
  });
  log.info("terminal opened", { sessionId, deviceId: device.deviceId, userId: actor.userId });
  return { sessionId };
}

async function assertOpenable(actor: Actor, device: { id: string; status: DeviceStatus }) {
  if (device.status !== DeviceStatus.ONLINE) throw new TerminalError("Device is offline", 409);
  const [onDevice, byUser] = await Promise.all([
    prisma.terminalSession.count({ where: { deviceId: device.id, closedAt: null } }),
    prisma.terminalSession.count({ where: { userId: actor.userId, closedAt: null } }),
  ]);
  if (onDevice >= MAX_PER_DEVICE) {
    throw new TerminalError(`This device already has ${MAX_PER_DEVICE} open terminals`, 429);
  }
  if (byUser >= MAX_PER_USER) {
    throw new TerminalError(`You already have ${MAX_PER_USER} open terminals; close one first`, 429);
  }
}

/**
 * Returns the id of the approved request whose grant was just spent, or null
 * when the caller holds no live grant for this device. With a grant, the open
 * checks run first so a failure leaves the grant unspent.
 */
async function consumeTerminalGrantIfOpenable(
  actor: Actor,
  device: { id: string; deviceId: string; status: DeviceStatus },
): Promise<string | null> {
  const live = await prisma.commandApprovalRequest.count({
    where: {
      teamId: actor.teamId,
      requesterId: actor.userId,
      kind: "TERMINAL",
      status: "APPROVED",
      targetDeviceIds: { has: device.deviceId },
      grantUsedAt: null,
      grantExpiresAt: { gt: new Date() },
    },
  });
  if (live === 0) return null;
  await assertOpenable(actor, device);
  return consumeTerminalGrant(actor.userId, actor.teamId, device.deviceId);
}

/**
 * The caller's own open session. Terminals are personal: a teammate with the
 * same permission still cannot type into, or watch, someone else's shell.
 */
async function ownSession(actor: Actor, sessionId: string) {
  const s = await prisma.terminalSession.findFirst({
    where: { id: sessionId, teamId: actor.teamId, userId: actor.userId },
    select: {
      id: true,
      closedAt: true,
      lastActivityAt: true,
      device: { select: { deviceId: true } },
    },
  });
  if (!s) throw new TerminalError("Terminal not found", 404);
  return s;
}

export type TerminalInput =
  | { t: "i"; d: string }
  | { t: "r"; cols: number; rows: number };

export async function sendInput(actor: Actor, sessionId: string, input: TerminalInput) {
  const s = await ownSession(actor, sessionId);
  if (s.closedAt) throw new TerminalError("Terminal is closed", 410);
  await publishCommand(topics.ptyIn(s.device.deviceId, s.id), input);
  if (input.t === "i") await touch(s.id, s.lastActivityAt);
}

export async function closeTerminal(actor: Actor, sessionId: string) {
  const s = await ownSession(actor, sessionId);
  if (s.closedAt) return;
  await publishCommand(topics.ptyIn(s.device.deviceId, s.id), { t: "c" });
  // The agent answers with an exit frame. If it is gone, the reaper closes
  // the record after the device is marked offline.
}

/** Throttled: one write per interval is enough for the idle backstop. */
async function touch(sessionId: string, last: Date) {
  if (Date.now() - last.getTime() < ACTIVITY_WRITE_INTERVAL_MS) return;
  await prisma.terminalSession.updateMany({
    where: { id: sessionId, lastActivityAt: { lt: new Date(Date.now() - ACTIVITY_WRITE_INTERVAL_MS) } },
    data: { lastActivityAt: new Date() },
  });
}

/** Marks a session closed exactly once, audits it and tells the browser. */
export async function closeSession(sessionId: string, reason: string, code: number | null) {
  const closedAt = new Date();
  const done = await prisma.terminalSession.updateMany({
    where: { id: sessionId, closedAt: null },
    data: { closedAt, closeReason: reason.slice(0, 200), exitCode: code },
  });
  if (done.count !== 1) return;
  const s = await prisma.terminalSession.findUnique({
    where: { id: sessionId },
    select: { teamId: true, userId: true, openedAt: true, transcriptBytes: true, device: { select: { deviceId: true } } },
  });
  if (s) {
    await prisma.auditLog.create({
      data: {
        userId: s.userId,
        teamId: s.teamId,
        action: AuditAction.TERMINAL_CLOSED,
        targetType: "device",
        targetId: s.device.deviceId,
        metadata: {
          sessionId,
          reason,
          exitCode: code,
          durationSec: Math.round((closedAt.getTime() - s.openedAt.getTime()) / 1000),
          transcriptBytes: s.transcriptBytes,
        },
      },
    });
  }
  sessionCache.delete(sessionId);
  await publish(terminalChannel(sessionId), { type: "terminal.exit", sessionId, code, reason });
}

/**
 * Output frames arrive many times a second, so the session lookup is cached
 * briefly. The cache only ever answers "this session belongs to this device".
 */
const sessionCache = new Map<
  string,
  { deviceId: string; full: boolean; bytes: number; lastActivityAt: Date; at: number }
>();

async function lookup(sessionId: string) {
  const hit = sessionCache.get(sessionId);
  if (hit && Date.now() - hit.at < 60_000) return hit;
  const s = await prisma.terminalSession.findFirst({
    where: { id: sessionId, closedAt: null },
    select: { transcriptFull: true, transcriptBytes: true, lastActivityAt: true, device: { select: { deviceId: true } } },
  });
  if (!s) {
    sessionCache.delete(sessionId);
    return null;
  }
  const entry = {
    deviceId: s.device.deviceId,
    full: s.transcriptFull,
    bytes: s.transcriptBytes,
    lastActivityAt: s.lastActivityAt,
    at: Date.now(),
  };
  sessionCache.set(sessionId, entry);
  if (sessionCache.size > 1000) sessionCache.delete(sessionCache.keys().next().value!);
  return entry;
}

/** Worker hook for zenstier/{device}/pty/{session}/out. */
export async function handlePtyOutput(publicDeviceId: string, sessionId: string, raw: Buffer) {
  // Taken before any await: replay timing is the gap between arrivals, and
  // a slow lookup or insert must not stretch it.
  const receivedAt = new Date();
  let frame;
  try {
    frame = ptyFrameSchema.parse(JSON.parse(raw.toString()));
  } catch {
    log.warn("invalid terminal frame", { deviceId: publicDeviceId, sessionId });
    return;
  }
  const s = await lookup(sessionId);
  // The topic proves which device sent this (broker ACL); it must be the
  // device the session was opened on.
  if (!s || s.deviceId !== publicDeviceId) return;

  if (frame.t === "x") {
    await closeSession(sessionId, frame.reason ?? "exited", frame.code ?? null);
    return;
  }

  await publish(terminalChannel(sessionId), {
    type: "terminal.output",
    sessionId,
    seq: frame.seq,
    data: frame.d,
  });

  const cap = env.TERMINAL_TRANSCRIPT_MAX_KB * 1024;
  if (!s.full && cap > 0) {
    const data = Buffer.from(frame.d, "base64");
    const full = s.bytes + data.length >= cap;
    try {
      await prisma.$transaction([
        prisma.terminalOutput.create({ data: { sessionId, seq: frame.seq, data, at: receivedAt } }),
        prisma.terminalSession.update({
          where: { id: sessionId },
          data: { transcriptBytes: { increment: data.length }, transcriptFull: full },
        }),
      ]);
      s.bytes += data.length;
      s.full = full;
    } catch (err) {
      if (!(err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002")) throw err;
    }
  }
  if (Date.now() - s.lastActivityAt.getTime() > ACTIVITY_WRITE_INTERVAL_MS) {
    s.lastActivityAt = new Date();
    await prisma.terminalSession.update({ where: { id: sessionId }, data: { lastActivityAt: s.lastActivityAt } });
  }
}

/**
 * Worker hook for the pty_open result: a refusal closes the session. Only the
 * device the session was opened on may close it this way; `publicDeviceId`
 * comes from the result topic, which the broker ACL ties to the sender.
 */
export async function handleOpenResult(
  publicDeviceId: string,
  commandId: string,
  status: string | undefined,
  error: string | undefined,
) {
  if (status === "completed") return;
  const sessionId = commandId.slice(TERMINAL_ID_PREFIX.length);
  const s = await lookup(sessionId);
  if (!s || s.deviceId !== publicDeviceId) {
    if (s) log.error("device answered another device's terminal", { deviceId: publicDeviceId, sessionId });
    return;
  }
  await closeSession(sessionId, error ?? `Agent could not open a terminal (${status ?? "unknown"})`, null);
}

/** Stored output after `afterSeq`, for a reconnecting browser. */
export async function replay(actor: Actor, sessionId: string, afterSeq: number) {
  const s = await ownSession(actor, sessionId);
  const rows = await prisma.terminalOutput.findMany({
    where: { sessionId, seq: { gt: afterSeq } },
    orderBy: { seq: "desc" },
    take: 400,
    select: { seq: true, data: true },
  });
  return {
    closed: s.closedAt !== null,
    frames: rows.reverse().map((r) => ({ seq: r.seq, data: Buffer.from(r.data).toString("base64") })),
  };
}

/** Full stored transcript for review by anyone with audit access. */
export async function transcript(teamId: string, sessionId: string) {
  const s = await prisma.terminalSession.findFirst({
    where: { id: sessionId, teamId },
    select: {
      id: true,
      openedAt: true,
      closedAt: true,
      user: { select: { name: true, email: true } },
      device: { select: { name: true, deviceId: true } },
    },
  });
  if (!s) throw new TerminalError("Terminal not found", 404);
  // Same rule as recordings: polling an open session's transcript would let
  // an auditor follow someone else's live shell.
  if (!s.closedAt) {
    throw new TerminalError("This session is still open; its transcript is available after it closes", 409);
  }
  const rows = await prisma.terminalOutput.findMany({
    where: { sessionId },
    orderBy: { seq: "asc" },
    select: { data: true },
  });
  return { session: s, data: Buffer.concat(rows.map((r) => Buffer.from(r.data))) };
}

const recordingSessionSelect = {
  id: true,
  cols: true,
  rows: true,
  openedAt: true,
  closedAt: true,
  closeReason: true,
  exitCode: true,
  transcriptBytes: true,
  transcriptFull: true,
  user: { select: { name: true, email: true } },
  device: { select: { deviceId: true, name: true } },
} satisfies Prisma.TerminalSessionSelect;

/** Session details for the replay page; no output, so viewing it is not audited. */
export async function recordingSession(teamId: string, sessionId: string) {
  return prisma.terminalSession.findFirst({
    where: { id: sessionId, teamId },
    select: recordingSessionSelect,
  });
}

/**
 * Stored output with per-frame arrival times, for replay by anyone with audit
 * access in the session's team.
 *
 * Only closed sessions: a recording of an open one would be a way to watch a
 * teammate's live shell, which terminals deliberately do not allow. The
 * owner follows their own open session through the live stream instead.
 */
export async function recording(teamId: string, sessionId: string) {
  const session = await recordingSession(teamId, sessionId);
  if (!session) throw new TerminalError("Terminal not found", 404);
  if (!session.closedAt) {
    throw new TerminalError("This session is still open; it can be replayed after it closes", 409);
  }
  const frames = await prisma.terminalOutput.findMany({
    where: { sessionId },
    orderBy: { seq: "asc" },
    select: { seq: true, at: true, data: true },
  });
  return { session, frames };
}

export type RecordingFormat = "replay" | "cast" | "log" | "ai";

/**
 * Who looked at which session's output, and how. Written before the bytes
 * are returned, so a failed audit write fails the request.
 */
export async function auditRecordingView(
  actor: Actor,
  session: { id: string; device: { deviceId: string; name: string }; user: { email: string } },
  format: RecordingFormat,
) {
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.TERMINAL_REPLAYED,
      targetType: "device",
      targetId: session.device.deviceId,
      metadata: {
        sessionId: session.id,
        format,
        device: session.device.name,
        sessionUser: session.user.email,
      },
    },
  });
}

export async function listTerminals(teamId: string, deviceInternalId: string) {
  const rows = await prisma.terminalSession.findMany({
    where: { teamId, deviceId: deviceInternalId },
    orderBy: { openedAt: "desc" },
    take: 20,
    select: {
      id: true,
      openedAt: true,
      closedAt: true,
      closeReason: true,
      exitCode: true,
      transcriptBytes: true,
      transcriptFull: true,
      userId: true,
      user: { select: { name: true, email: true } },
    },
  });
  return rows.map(({ user, ...r }) => ({ ...r, by: user.name ?? user.email }));
}

/**
 * Worker backstop. The agent enforces idle and lifetime limits itself; this
 * closes the records it can no longer report on (device gone, agent killed).
 */
export async function reapTerminals() {
  const now = Date.now();
  const grace = 5 * 60_000;
  const stale = await prisma.terminalSession.findMany({
    where: {
      closedAt: null,
      OR: [
        { device: { status: { not: DeviceStatus.ONLINE } } },
        { lastActivityAt: { lt: new Date(now - idleMs() - grace) } },
        { openedAt: { lt: new Date(now - maxMs() - grace) } },
      ],
    },
    select: { id: true, device: { select: { deviceId: true, status: true } } },
    take: 100,
  });
  for (const s of stale) {
    if (s.device.status === DeviceStatus.ONLINE) {
      await publishCommand(topics.ptyIn(s.device.deviceId, s.id), { t: "c" }).catch(() => {});
    }
    await closeSession(
      s.id,
      s.device.status === DeviceStatus.ONLINE ? "no response from device" : "device went offline",
      null,
    );
  }
}
