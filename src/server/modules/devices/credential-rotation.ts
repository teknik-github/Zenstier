import "server-only";
import { randomBytes, randomUUID } from "node:crypto";
import bcrypt from "bcryptjs";
import type { Prisma } from "@/generated/prisma/client";
import {
  AuditAction,
  CredentialRotationState,
  DeviceStatus,
  TokenStatus,
} from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { dynsec, assertDynsecOk } from "@/server/infrastructure/mqtt/dynsec";
import { publishCommand } from "@/server/infrastructure/mqtt/publisher";
import {
  CREDENTIAL_ID_PREFIX,
  PROTOCOL_VERSION,
  topics,
  type ResultPayload,
} from "@/lib/protocol";

/**
 * Broker credential rotation.
 *
 * The device must never be locked out, so the broker only changes after the
 * agent has durably staged the new password:
 *
 *   REQUESTED  a member (or the team's interval) asked; waits for the device
 *              to be online.
 *   SENT       the worker generated a password, kept it in memory only, and
 *              published rotate_credential (id `cred-…`, no history row).
 *   SWITCHED   the agent answered `completed` (password on disk beside the
 *              old one); the worker then set it with setClientPassword,
 *              which also drops the live session.
 *   COMPLETED  the agent reconnected with it and reported its id as the
 *              status `credential_id`.
 *   FAILED     anything else. The broker is left alone on every path that
 *              ends here, except a setClientPassword with no answer, which
 *              may have applied: the agent still holds the password, and its
 *              report of the id completes the rotation from FAILED.
 *
 * Failure points:
 *  - No acknowledgement (old agent, offline, lost message): SENT times out,
 *    FAILED, broker untouched. An old agent answers `rejected` sooner.
 *  - Worker restart while SENT: the password died with the process, so the
 *    rotation fails; the agent's staged copy is harmless and is replaced by
 *    the next rotation.
 *  - Worker crash between setClientPassword and the SWITCHED write: the agent
 *    reconnects with the new password and reports it; a report completes a
 *    rotation from SENT too.
 *  - Agent crash mid-write: the config is written atomically and synced
 *    before the acknowledgement, so either nothing was acknowledged or the
 *    password is on disk.
 *
 * The password never reaches the database (only a bcrypt hash on the token,
 * as at enrollment), Redis, logs, audit metadata or SSE.
 *
 * Not routed through `dispatchCommand` or the approval gate: it runs no
 * command on the host (nothing for a command allowlist to match), cannot
 * change what a device can reach, and must keep working on a schedule.
 * `device:rotate_credential` gates the manual paths and
 * `team:manage_settings` the interval.
 */

const log = logger.child({ module: "credential-rotation" });

/** How long the agent has to stage the password. */
export const ACK_TIMEOUT_MS = 60_000;
/** The agent refuses the command after this; shorter than ACK_TIMEOUT_MS. */
const COMMAND_TTL_MS = 50_000;
/** Rotations sent per tick: each one makes a device reconnect. */
const DISPATCH_BATCH = 25;
const AUTO_SCAN_INTERVAL_MS = 60_000;
/** An automatic rotation that failed is retried no sooner than this. */
const AUTO_RETRY_AFTER_MS = 24 * 60 * 60_000;
/** SWITCHED for this long (device gone quiet) may be requested again. */
export const SWITCHED_STALE_MS = 10 * 60_000;
const PUBLISH_TIMEOUT_MS = 10_000;

export const MIN_ROTATION_DAYS = 1;
export const MAX_ROTATION_DAYS = 365;

export const ROTATION_IN_FLIGHT: CredentialRotationState[] = [
  CredentialRotationState.REQUESTED,
  CredentialRotationState.SENT,
  CredentialRotationState.SWITCHED,
];

/**
 * Whether a rotation is still moving. A SWITCHED one whose agent has gone
 * quiet is not: the page stops polling and a new rotation may be requested.
 */
export function isRotationInFlight(
  state: CredentialRotationState | null,
  updatedAt: Date | null,
  now = Date.now(),
): boolean {
  if (!state || !ROTATION_IN_FLIGHT.includes(state)) return false;
  if (state !== CredentialRotationState.SWITCHED) return true;
  return now - (updatedAt?.getTime() ?? 0) <= SWITCHED_STALE_MS;
}

export function isCredentialRotationId(id: string): boolean {
  return id.startsWith(CREDENTIAL_ID_PREFIX);
}

/** Enrolled and not revoked: the broker has a live credential to change. */
const ROTATABLE: Prisma.DeviceWhereInput = {
  tokens: { some: { status: TokenStatus.CONSUMED } },
};

function requestableWhere(now: number): Prisma.DeviceWhereInput {
  return {
    OR: [
      { credentialRotationState: null },
      {
        credentialRotationState: {
          in: [CredentialRotationState.COMPLETED, CredentialRotationState.FAILED],
        },
      },
      {
        credentialRotationState: CredentialRotationState.SWITCHED,
        credentialRotationUpdatedAt: { lt: new Date(now - SWITCHED_STALE_MS) },
      },
    ],
  };
}

// ── Requests (web process) ──────────────────────────────────────────────────

export interface RotationActor {
  userId: string;
  teamId: string;
}

/**
 * Marks devices for rotation; the worker sends it once each is online.
 * `deviceId` is the public id, re-resolved against the team. Devices already
 * rotating, not enrolled or revoked are skipped.
 */
export async function requestCredentialRotation(
  actor: RotationActor,
  target: { deviceId: string } | { all: true },
): Promise<{ requested: number }> {
  const now = Date.now();
  const where: Prisma.DeviceWhereInput = {
    teamId: actor.teamId,
    ...("deviceId" in target ? { deviceId: target.deviceId } : {}),
    AND: [ROTATABLE, requestableWhere(now)],
  };
  const devices = await prisma.device.findMany({
    where,
    select: { id: true, deviceId: true, name: true },
  });
  if (devices.length === 0) return { requested: 0 };

  const { count } = await prisma.device.updateMany({
    where: { ...where, id: { in: devices.map((d) => d.id) } },
    data: {
      credentialRotationState: CredentialRotationState.REQUESTED,
      credentialRotationUpdatedAt: new Date(now),
      credentialRotationError: null,
      credentialRotationRequestedBy: actor.userId,
    },
  });

  const single = "deviceId" in target ? devices[0] : null;
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.DEVICE_CREDENTIAL_ROTATION_REQUESTED,
      targetType: single ? "device" : "team",
      targetId: single ? single.id : actor.teamId,
      metadata: single
        ? { deviceId: single.deviceId, name: single.name }
        : { all: true, count },
    },
  });
  return { requested: count };
}

/** Sets the team's automatic rotation interval; null turns it off. */
export async function setCredentialRotationDays(
  actor: RotationActor,
  days: number | null,
): Promise<void> {
  if (
    days !== null &&
    (!Number.isInteger(days) || days < MIN_ROTATION_DAYS || days > MAX_ROTATION_DAYS)
  ) {
    throw new Error(`Choose between ${MIN_ROTATION_DAYS} and ${MAX_ROTATION_DAYS} days`);
  }
  const team = await prisma.team.findUniqueOrThrow({
    where: { id: actor.teamId },
    select: { credentialRotationDays: true },
  });
  if (team.credentialRotationDays === days) return;
  await prisma.team.update({
    where: { id: actor.teamId },
    data: { credentialRotationDays: days },
  });
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.TEAM_SETTINGS_UPDATED,
      targetType: "team",
      targetId: actor.teamId,
      metadata: {
        credentialRotationDays: { from: team.credentialRotationDays, to: days },
      },
    },
  });
}

/** Counts for the team settings card. */
export async function credentialRotationSummary(teamId: string) {
  const [rotatable, inFlight, failed, never] = await Promise.all([
    prisma.device.count({ where: { teamId, ...ROTATABLE } }),
    prisma.device.count({
      where: { teamId, credentialRotationState: { in: ROTATION_IN_FLIGHT } },
    }),
    prisma.device.count({
      where: { teamId, credentialRotationState: CredentialRotationState.FAILED },
    }),
    prisma.device.count({ where: { teamId, ...ROTATABLE, credentialRotatedAt: null } }),
  ]);
  return { rotatable, inFlight, failed, never };
}

// ── Worker ──────────────────────────────────────────────────────────────────

interface InFlight {
  devicePk: string;
  /** Public id: the MQTT username and topic segment. */
  deviceId: string;
  teamId: string;
  requestedBy: string | null;
  password: string;
  sentAt: number;
  /** "switching" while the acknowledgement is being acted on. */
  phase: "sent" | "switching";
}

/**
 * Passwords between publish and acknowledgement, in the worker's memory only.
 * The worker is a single process (fixed MQTT client id), and it is the only
 * one that receives results, so the acknowledgement always lands here.
 */
const inFlight = new Map<string, InFlight>();
const PROCESS_STARTED_AT = Date.now();
let ticking = false;
let lastAutoScan = 0;

/**
 * Worker timer. Overlapping ticks are skipped. `now` only moves the
 * acknowledgement deadline, for scripts/verify-rotation.ts.
 */
export async function runCredentialRotation(now = Date.now()): Promise<void> {
  if (ticking) return;
  ticking = true;
  try {
    await expireUnacknowledged(now);
    if (Date.now() - lastAutoScan >= AUTO_SCAN_INTERVAL_MS) {
      lastAutoScan = Date.now();
      await scheduleAutomaticRotations();
    }
    await dispatchRequested();
  } finally {
    ticking = false;
  }
}

async function audit(
  action: AuditAction,
  d: { devicePk: string; deviceId: string; teamId: string; requestedBy: string | null },
  metadata: Record<string, unknown>,
) {
  await prisma.auditLog.create({
    data: {
      userId: d.requestedBy,
      teamId: d.teamId,
      action,
      targetType: "device",
      targetId: d.devicePk,
      metadata: { deviceId: d.deviceId, automatic: d.requestedBy === null, ...metadata },
    },
  });
}

/** Fails one rotation, if it is still in `from` under this id. */
async function fail(
  d: { devicePk: string; deviceId: string; teamId: string; requestedBy: string | null },
  rotationId: string | null,
  from: CredentialRotationState,
  error: string,
) {
  const { count } = await prisma.device.updateMany({
    where: {
      id: d.devicePk,
      credentialRotationState: from,
      ...(rotationId ? { credentialRotationId: rotationId } : {}),
    },
    data: {
      credentialRotationState: CredentialRotationState.FAILED,
      credentialRotationUpdatedAt: new Date(),
      credentialRotationError: error,
    },
  });
  if (!count) return;
  log.warn("credential rotation failed", { deviceId: d.deviceId, rotationId, error });
  await audit(AuditAction.DEVICE_CREDENTIAL_ROTATION_FAILED, d, {
    ...(rotationId ? { rotationId } : {}),
    error,
  });
}

const OLD_PASSWORD_KEPT = "The device keeps its previous password.";

async function expireUnacknowledged(now: number) {
  const sent = await prisma.device.findMany({
    where: { credentialRotationState: CredentialRotationState.SENT },
    select: {
      id: true,
      deviceId: true,
      teamId: true,
      credentialRotationId: true,
      credentialRotationRequestedBy: true,
      credentialRotationUpdatedAt: true,
    },
  });
  for (const row of sent) {
    const id = row.credentialRotationId;
    const entry = id ? inFlight.get(id) : undefined;
    const d = {
      devicePk: row.id,
      deviceId: row.deviceId,
      teamId: row.teamId,
      requestedBy: row.credentialRotationRequestedBy,
    };
    if (!entry) {
      // Sent after this process started, so by another live process (a
      // verify script, or a worker overlapping a restart) that still holds
      // the password. Leave it to that process until the ack window closes.
      const sentAt = row.credentialRotationUpdatedAt?.getTime() ?? 0;
      const sentByLiveProcess = sentAt >= PROCESS_STARTED_AT;
      if (sentByLiveProcess && now - sentAt <= ACK_TIMEOUT_MS) continue;
      await fail(
        d,
        id,
        CredentialRotationState.SENT,
        sentByLiveProcess
          ? `The agent did not acknowledge within ${ACK_TIMEOUT_MS / 1000} seconds; it may have gone offline. ${OLD_PASSWORD_KEPT}`
          : // Sent by a previous worker process; its password is gone.
            `The worker restarted before the agent acknowledged. ${OLD_PASSWORD_KEPT}`,
      );
    } else if (entry.phase === "sent" && now - entry.sentAt > ACK_TIMEOUT_MS) {
      inFlight.delete(id!);
      await fail(
        d,
        id,
        CredentialRotationState.SENT,
        `The agent did not acknowledge within ${ACK_TIMEOUT_MS / 1000} seconds; it may have gone offline. ${OLD_PASSWORD_KEPT}`,
      );
    }
  }
}

async function scheduleAutomaticRotations() {
  const teams = await prisma.team.findMany({
    where: { credentialRotationDays: { not: null } },
    select: { id: true, credentialRotationDays: true },
  });
  const now = Date.now();
  for (const team of teams) {
    const cutoff = new Date(now - team.credentialRotationDays! * 24 * 60 * 60_000);
    const { count } = await prisma.device.updateMany({
      where: {
        teamId: team.id,
        AND: [
          ROTATABLE,
          {
            OR: [
              { credentialRotatedAt: { lt: cutoff } },
              { credentialRotatedAt: null, createdAt: { lt: cutoff } },
            ],
          },
          {
            OR: [
              { credentialRotationState: null },
              { credentialRotationState: CredentialRotationState.COMPLETED },
              {
                credentialRotationState: CredentialRotationState.FAILED,
                credentialRotationUpdatedAt: { lt: new Date(now - AUTO_RETRY_AFTER_MS) },
              },
            ],
          },
        ],
      },
      data: {
        credentialRotationState: CredentialRotationState.REQUESTED,
        credentialRotationUpdatedAt: new Date(now),
        credentialRotationError: null,
        credentialRotationRequestedBy: null,
      },
    });
    if (count) log.info("automatic credential rotation due", { teamId: team.id, devices: count });
  }
}

function withTimeout<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${what} timed out`)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function dispatchRequested() {
  const due = await prisma.device.findMany({
    where: {
      credentialRotationState: CredentialRotationState.REQUESTED,
      // Revoked devices too, so they fail instead of waiting forever.
      OR: [
        { status: DeviceStatus.ONLINE },
        { tokens: { none: { status: TokenStatus.CONSUMED } } },
      ],
    },
    orderBy: { credentialRotationUpdatedAt: "asc" },
    take: DISPATCH_BATCH,
    select: {
      id: true,
      deviceId: true,
      teamId: true,
      credentialRotationRequestedBy: true,
      tokens: { select: { status: true } },
    },
  });

  for (const row of due) {
    const d = {
      devicePk: row.id,
      deviceId: row.deviceId,
      teamId: row.teamId,
      requestedBy: row.credentialRotationRequestedBy,
    };
    if (!row.tokens.some((t) => t.status === TokenStatus.CONSUMED)) {
      await fail(d, null, CredentialRotationState.REQUESTED, "The device's credentials were revoked.");
      continue;
    }

    const id = `${CREDENTIAL_ID_PREFIX}${randomUUID()}`;
    // 256 bits, the same strength as the enrollment password.
    const password = randomBytes(32).toString("base64url");
    inFlight.set(id, { ...d, password, sentAt: Date.now(), phase: "sent" });

    const claimed = await prisma.device.updateMany({
      where: { id: row.id, credentialRotationState: CredentialRotationState.REQUESTED },
      data: {
        credentialRotationState: CredentialRotationState.SENT,
        credentialRotationId: id,
        credentialRotationUpdatedAt: new Date(),
        credentialRotationError: null,
      },
    });
    if (!claimed.count) {
      inFlight.delete(id);
      continue;
    }

    const issuedAt = new Date();
    try {
      await withTimeout(
        publishCommand(topics.command(row.deviceId), {
          v: PROTOCOL_VERSION,
          id,
          type: "rotate_credential",
          issued_at: issuedAt.toISOString(),
          expires_at: new Date(issuedAt.getTime() + COMMAND_TTL_MS).toISOString(),
          credential: { password },
        }),
        PUBLISH_TIMEOUT_MS,
        "publish",
      );
      log.info("credential rotation sent", { deviceId: row.deviceId, rotationId: id });
    } catch (err) {
      inFlight.delete(id);
      await fail(
        d,
        id,
        CredentialRotationState.SENT,
        `Could not reach the broker to send the new password (${String(err)}). ${OLD_PASSWORD_KEPT}`,
      );
    }
  }
}

function explainRefusal(payload: ResultPayload): string {
  const detail = (payload.error ?? "").slice(0, 300);
  switch (payload.error_code) {
    case "invalid_command":
    case "unsupported_type":
      return `The agent on this device does not support credential rotation; update the agent first. ${OLD_PASSWORD_KEPT}`;
    case "credential_failed":
      return `The agent could not save the new password${detail ? ` (${detail})` : ""}. ${OLD_PASSWORD_KEPT}`;
    case "expired":
      return `The command reached the agent after it expired; check the device's clock. ${OLD_PASSWORD_KEPT}`;
    default:
      return `The agent refused the rotation${detail ? ` (${detail})` : ""}. ${OLD_PASSWORD_KEPT}`;
  }
}

/**
 * The agent's answer to rotate_credential. `deviceId` comes from the result
 * topic, which the broker ties to the publishing device's credential.
 */
export async function handleCredentialRotationResult(
  deviceId: string,
  payload: ResultPayload,
): Promise<void> {
  if (payload.kind !== "result") return;
  const entry = inFlight.get(payload.id);
  if (!entry) {
    log.info("result for an unknown or expired credential rotation", {
      deviceId,
      rotationId: payload.id,
      status: payload.status,
    });
    return;
  }
  if (entry.deviceId !== deviceId) {
    log.error("device answered another device's credential rotation", {
      deviceId,
      rotationId: payload.id,
    });
    return;
  }
  // QoS 1 may deliver the answer twice; only the first acts.
  if (entry.phase !== "sent") return;
  entry.phase = "switching";

  try {
    if (payload.status !== "completed") {
      await fail(entry, payload.id, CredentialRotationState.SENT, explainRefusal(payload));
      return;
    }

    // Broker first: if the worker dies right after, the agent's report of the
    // new id still completes the rotation (see the header).
    try {
      assertDynsecOk(
        await dynsec.send([
          { command: "setClientPassword", username: deviceId, password: entry.password },
        ]),
      );
    } catch (err) {
      await fail(
        entry,
        payload.id,
        CredentialRotationState.SENT,
        `The broker did not confirm the new password (${String(err)}). It may still have applied: the agent holds both passwords, and the rotation completes if it reconnects with the new one.`,
      );
      return;
    }

    const switched = await prisma.device.updateMany({
      where: {
        id: entry.devicePk,
        credentialRotationId: payload.id,
        credentialRotationState: CredentialRotationState.SENT,
      },
      data: {
        credentialRotationState: CredentialRotationState.SWITCHED,
        credentialRotationUpdatedAt: new Date(),
      },
    });
    // As at enrollment, the token keeps only a hash.
    await prisma.authToken.updateMany({
      where: { deviceId: entry.devicePk, status: TokenStatus.CONSUMED },
      data: { mqttPasswordHash: await bcrypt.hash(entry.password, 10) },
    });
    log.info("broker credential switched", {
      deviceId,
      rotationId: payload.id,
      // 0 when the agent's reconnect was processed first.
      recorded: switched.count,
    });
  } finally {
    inFlight.delete(payload.id);
  }
}

/**
 * Called for every `online` status. An agent reports the rotation id of the
 * password it connected with, which proves the broker holds that password.
 */
export async function confirmCredentialFromStatus(
  device: {
    id: string;
    deviceId: string;
    teamId: string;
    credentialRotationId: string | null;
    credentialRotationState: CredentialRotationState | null;
    credentialRotationRequestedBy: string | null;
  },
  reportedId: string | undefined,
): Promise<void> {
  if (!reportedId || reportedId !== device.credentialRotationId) return;
  const confirmable: CredentialRotationState[] = [
    CredentialRotationState.SENT,
    CredentialRotationState.SWITCHED,
    CredentialRotationState.FAILED,
  ];
  if (!device.credentialRotationState || !confirmable.includes(device.credentialRotationState)) {
    return;
  }
  const now = new Date();
  const { count } = await prisma.device.updateMany({
    where: {
      id: device.id,
      credentialRotationId: reportedId,
      credentialRotationState: { in: confirmable },
    },
    data: {
      credentialRotationState: CredentialRotationState.COMPLETED,
      credentialRotatedAt: now,
      credentialRotationUpdatedAt: now,
      credentialRotationError: null,
    },
  });
  if (!count) return;
  log.info("credential rotation completed", { deviceId: device.deviceId, rotationId: reportedId });
  await audit(
    AuditAction.DEVICE_CREDENTIAL_ROTATED,
    {
      devicePk: device.id,
      deviceId: device.deviceId,
      teamId: device.teamId,
      requestedBy: device.credentialRotationRequestedBy,
    },
    { rotationId: reportedId },
  );
}
