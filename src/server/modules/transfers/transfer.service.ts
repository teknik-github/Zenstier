import "server-only";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import path from "node:path";
import type { Readable } from "node:stream";
import {
  AuditAction,
  CommandStatus,
  DeviceStatus,
  TransferDirection,
  TransferStatus,
} from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { publishCommand } from "@/server/infrastructure/mqtt/publisher";
import { publish, deviceChannel } from "@/server/infrastructure/events/bus";
import { checkCommandRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { hashToken } from "@/server/modules/tokens/token.service";
import { PROTOCOL_VERSION, topics, type ResultPayload } from "@/lib/protocol";
import type { ClientAddress } from "@/lib/ip";
import { checkDeviceHttpAccess } from "@/server/modules/devices/ip-policy";
import {
  assertActionAllowed,
  CommandNotAllowedError,
  holdActionIfRequired,
  loadApprovalPolicy,
  type HeldForApproval,
} from "@/server/modules/approvals/approval.gate";
import { evaluateActionPolicy, type GatedAction } from "@/server/modules/approvals/policy";
import {
  maxTransferBytes,
  removeStored,
  storagePath,
  storeStream,
  type StoredFile,
} from "./storage";

const log = logger.child({ module: "transfers" });

/** The agent must start before this; it holds the one-time HTTP token. */
const START_WINDOW_MS = 5 * 60_000;
/** The token outlives the start window by enough for a slow connect. */
const TOKEN_TTL_MS = 15 * 60_000;
/** Whole transfer, enforced by the agent and backstopped by the reaper. */
const TRANSFER_TIMEOUT_MS = 10 * 60_000;

export class TransferError extends Error {
  constructor(
    message: string,
    readonly status = 400,
  ) {
    super(message);
    this.name = "TransferError";
  }
}

interface Actor {
  userId: string;
  teamId: string;
}

/**
 * Remote paths are absolute and printable. Control characters would make the
 * history and audit entries lie about what was written where.
 */
export function normaliseRemotePath(raw: string): string {
  const p = raw.trim();
  if (!p.startsWith("/")) throw new TransferError("Path must be absolute, e.g. /etc/motd");
  if (p.length > 4096) throw new TransferError("Path is too long");
  if (/[\x00-\x1f\x7f]/.test(p)) throw new TransferError("Path contains control characters");
  const keepSlash = p.endsWith("/");
  const clean = path.posix.normalize(p);
  return keepSlash && !clean.endsWith("/") ? `${clean}/` : clean;
}

/** Reduces an uploaded file name to something safe to append to a directory. */
function safeBaseName(name: string): string {
  const base = path.posix.basename(name.replaceAll("\\", "/")).replace(/[^\w.\-]/g, "_");
  if (!base || base === "." || base === "..") throw new TransferError("Give the file a name, or a full destination path");
  return base.slice(0, 200);
}

async function teamDevice(teamId: string, publicDeviceId: string) {
  const device = await prisma.device.findFirst({
    where: { teamId, deviceId: publicDeviceId },
    select: { id: true, deviceId: true, name: true, status: true },
  });
  if (!device) throw new TransferError("Device not found", 404);
  return device;
}

async function onlineDevice(teamId: string, publicDeviceId: string) {
  const device = await teamDevice(teamId, publicDeviceId);
  if (device.status !== DeviceStatus.ONLINE) throw new TransferError("Device is offline", 409);
  return device;
}

/**
 * The approval gate's two checks for a transfer: a restricted role may not
 * move files at all, and the team policy may hold the transfer for a second
 * member. Returns the hold, or null when the transfer may go ahead.
 */
async function gate(
  actor: Actor,
  action: Extract<GatedAction, "FILE_PUSH" | "FILE_PULL">,
  hold: () => Promise<HeldForApproval | null>,
): Promise<HeldForApproval | null> {
  try {
    await assertActionAllowed(actor.userId, actor.teamId, action);
    return await hold();
  } catch (err) {
    if (err instanceof CommandNotAllowedError) throw new TransferError(err.message, 403);
    throw err;
  }
}

/** Gate check without holding: only the role restriction. */
async function assertTransferAllowed(actor: Actor, action: "FILE_PUSH" | "FILE_PULL") {
  await gate(actor, action, async () => null);
}

async function enforceRateLimit(actor: Actor, publicDeviceId: string) {
  const limit = await checkCommandRateLimit(actor.userId, [publicDeviceId]);
  const wait = Math.max(limit.userRetryAfterMs, ...limit.limited.map((l) => l.retryAfterMs));
  if (wait > 0) {
    throw new TransferError(`Rate limit reached. Try again in ${Math.ceil(wait / 1000)}s`, 429);
  }
}

function tokenMatches(token: string, storedHash: string): boolean {
  const a = Buffer.from(hashToken(token), "hex");
  const b = Buffer.from(storedHash, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Writes the history row, transfer row and audit entry, then publishes the
 * command. Rows exist before the publish, as for every other command.
 */
async function issue(
  actor: Actor,
  device: { id: string; deviceId: string },
  opts: {
    direction: TransferDirection;
    remotePath: string;
    label: string;
    mode?: number;
    stored?: { key: string; size: number; sha256: string };
    /** Set when this transfer was held and then approved. */
    approvalRequestId?: string;
  },
) {
  const commandId = randomUUID();
  const transferId = randomUUID();
  const token = randomBytes(32).toString("base64url");
  const issuedAt = new Date();
  const push = opts.direction === TransferDirection.PUSH;

  await prisma.$transaction([
    prisma.command.create({
      data: {
        id: commandId,
        correlationId: commandId,
        userId: actor.userId,
        teamId: actor.teamId,
        deviceId: device.id,
        command: opts.label,
        status: CommandStatus.PENDING,
        timeoutMs: TRANSFER_TIMEOUT_MS,
      },
    }),
    prisma.fileTransfer.create({
      data: {
        id: transferId,
        teamId: actor.teamId,
        userId: actor.userId,
        deviceId: device.id,
        commandId,
        direction: opts.direction,
        remotePath: opts.remotePath,
        mode: opts.mode ?? null,
        size: opts.stored ? BigInt(opts.stored.size) : null,
        sha256: opts.stored?.sha256 ?? null,
        storageKey: opts.stored?.key ?? null,
        tokenHash: hashToken(token),
        expiresAt: new Date(issuedAt.getTime() + TOKEN_TTL_MS),
      },
    }),
    prisma.auditLog.create({
      data: {
        userId: actor.userId,
        teamId: actor.teamId,
        action: AuditAction.FILE_TRANSFER_REQUESTED,
        targetType: "device",
        targetId: device.deviceId,
        metadata: {
          direction: opts.direction,
          path: opts.remotePath,
          transferId,
          ...(opts.stored ? { size: opts.stored.size, sha256: opts.stored.sha256 } : {}),
          ...(opts.approvalRequestId ? { approvalRequestId: opts.approvalRequestId } : {}),
        },
      },
    }),
  ]);

  await publishCommand(topics.command(device.deviceId), {
    v: PROTOCOL_VERSION,
    id: commandId,
    type: push ? "file_get" : "file_put",
    issued_at: issuedAt.toISOString(),
    expires_at: new Date(issuedAt.getTime() + START_WINDOW_MS).toISOString(),
    issued_by: actor.userId,
    timeout_sec: TRANSFER_TIMEOUT_MS / 1000,
    transfer: {
      id: transferId,
      // Server-relative: the agent joins it to the URL it enrolled with and
      // refuses anything absolute, so the token cannot be sent elsewhere.
      url: `/api/v1/agent/transfers/${transferId}`,
      token,
      path: opts.remotePath,
      ...(push
        ? { size: opts.stored!.size, sha256: opts.stored!.sha256, mode: opts.mode }
        : { max_bytes: maxTransferBytes() }),
    },
  });
  await prisma.command.update({
    where: { id: commandId },
    data: { status: CommandStatus.DISPATCHED, dispatchedAt: new Date() },
  });

  log.info("file transfer requested", {
    transferId,
    direction: opts.direction,
    deviceId: device.deviceId,
  });
  return { transferId, commandId };
}

export type TransferStart = { transferId: string; commandId: string } | { approval: HeldForApproval };

/**
 * Dashboard → device. The upload is staged here until the agent fetches it.
 *
 * When the team's policy holds pushes, the staged file waits for the decision
 * with only the approval request pointing at it (pruneTransfers never sees
 * it). Approval issues the transfer, with a fresh token, as the requester;
 * rejection, cancellation or expiry deletes the bytes.
 */
export async function startPush(
  actor: Actor,
  input: {
    deviceId: string;
    remotePath: string;
    fileName: string;
    mode?: number;
    body: ReadableStream<Uint8Array> | Readable;
    reason?: string;
  },
): Promise<TransferStart> {
  let remotePath = normaliseRemotePath(input.remotePath);
  if (remotePath.endsWith("/")) remotePath += safeBaseName(input.fileName);
  if (input.mode !== undefined && !(Number.isInteger(input.mode) && input.mode >= 0 && input.mode <= 0o7777)) {
    throw new TransferError("Invalid file mode");
  }

  const device = await teamDevice(actor.teamId, input.deviceId);
  await assertTransferAllowed(actor, "FILE_PUSH");
  // Decided before the upload streams, so a push that goes straight out
  // fails fast on an offline device or the rate limit.
  const mayHold = evaluateActionPolicy(await loadApprovalPolicy(actor.teamId), "FILE_PUSH").required;
  if (!mayHold) await assertCanIssue(actor, device);

  const stored = await storeStream(input.body, maxTransferBytes());
  try {
    if (mayHold) {
      const held = await gate(actor, "FILE_PUSH", () =>
        holdActionIfRequired(actor.userId, actor.teamId, "FILE_PUSH", {
          deviceId: device.deviceId,
          summary: `[file push] ${remotePath} (${stored.size} bytes) to ${device.name}`,
          payload: {
            deviceId: device.deviceId,
            deviceName: device.name,
            remotePath,
            mode: input.mode ?? null,
            fileName: input.fileName.slice(0, 255),
            storageKey: stored.key,
            size: stored.size,
            sha256: stored.sha256,
          },
          reason: input.reason,
        }),
      );
      if (held) return { approval: held };
      // The policy was relaxed while the upload streamed.
      await assertCanIssue(actor, device);
    }
    return await issue(actor, device, {
      direction: TransferDirection.PUSH,
      remotePath,
      mode: input.mode,
      stored,
      label: `[file push] ${remotePath} (${stored.size} bytes)`,
    });
  } catch (err) {
    await removeStored(stored.key);
    throw err;
  }
}

async function assertCanIssue(actor: Actor, device: { deviceId: string; status: DeviceStatus }) {
  if (device.status !== DeviceStatus.ONLINE) throw new TransferError("Device is offline", 409);
  await enforceRateLimit(actor, device.deviceId);
}

/** Device → dashboard. */
export async function startPull(
  actor: Actor,
  input: { deviceId: string; remotePath: string; reason?: string },
): Promise<TransferStart> {
  const remotePath = normaliseRemotePath(input.remotePath);
  if (remotePath.endsWith("/")) throw new TransferError("Give the path of a file, not a directory");
  const device = await teamDevice(actor.teamId, input.deviceId);
  const held = await gate(actor, "FILE_PULL", () =>
    holdActionIfRequired(actor.userId, actor.teamId, "FILE_PULL", {
      deviceId: device.deviceId,
      summary: `[file pull] ${remotePath} from ${device.name}`,
      payload: { deviceId: device.deviceId, deviceName: device.name, remotePath },
      reason: input.reason,
    }),
  );
  if (held) return { approval: held };
  await assertCanIssue(actor, device);
  return issue(actor, device, {
    direction: TransferDirection.PULL,
    remotePath,
    label: `[file pull] ${remotePath}`,
  });
}

/**
 * Issues an approved push as its requester. Only the approval service calls
 * this, after claiming the request. The single-use token and its expiry are
 * minted here, at approval time, so a slow decision cannot eat the agent's
 * window. On success the transfer row owns the staged file; on failure the
 * caller deletes it.
 */
export async function issueApprovedPush(
  actor: Actor,
  approvalRequestId: string,
  staged: {
    deviceId: string;
    remotePath: string;
    mode: number | null;
    stored: StoredFile;
  },
) {
  await assertTransferAllowed(actor, "FILE_PUSH");
  const device = await onlineDevice(actor.teamId, staged.deviceId);
  await enforceRateLimit(actor, device.deviceId);
  const { size } = await stat(storagePath(staged.stored.key)).catch(() => {
    throw new TransferError("The uploaded file is no longer staged; upload it again", 410);
  });
  if (size !== staged.stored.size) {
    throw new TransferError("The staged file changed since it was uploaded", 409);
  }
  return issue(actor, device, {
    direction: TransferDirection.PUSH,
    remotePath: staged.remotePath,
    mode: staged.mode ?? undefined,
    stored: staged.stored,
    label: `[file push] ${staged.remotePath} (${staged.stored.size} bytes)`,
    approvalRequestId,
  });
}

/** Issues an approved pull as its requester; see issueApprovedPush. */
export async function issueApprovedPull(
  actor: Actor,
  approvalRequestId: string,
  pull: { deviceId: string; remotePath: string },
) {
  await assertTransferAllowed(actor, "FILE_PULL");
  const device = await onlineDevice(actor.teamId, pull.deviceId);
  await enforceRateLimit(actor, device.deviceId);
  return issue(actor, device, {
    direction: TransferDirection.PULL,
    remotePath: normaliseRemotePath(pull.remotePath),
    label: `[file pull] ${pull.remotePath}`,
    approvalRequestId,
  });
}

/**
 * Redeems an agent's one-time token. The conditional update is the lock: of
 * two concurrent requests with the same token, exactly one wins.
 *
 * `address` comes from client-ip.ts. A device with an address allowlist is
 * refused from anywhere else (and from an unverifiable address) BEFORE the
 * token is spent, so the real agent can still use it.
 */
async function redeem(id: string, token: string, direction: TransferDirection, address: ClientAddress) {
  const transfer = await prisma.fileTransfer.findUnique({
    where: { id },
    select: {
      id: true,
      tokenHash: true,
      direction: true,
      storageKey: true,
      size: true,
      commandId: true,
      device: { select: { id: true, deviceId: true } },
    },
  });
  if (!transfer || !tokenMatches(token, transfer.tokenHash) || transfer.direction !== direction) {
    throw new TransferError("Unauthorized", 401);
  }
  const access = await checkDeviceHttpAccess(transfer.device.id, address);
  if (!access.allowed) {
    const { recordDeviceBlocked } = await import("@/server/modules/devices/ip-observations");
    // Not awaited: alert delivery must not hold the refused request open.
    void recordDeviceBlocked({
      device: access.device,
      ip: address.ip,
      channel: "http",
      reason: access.reason,
      credentialVerified: true,
    }).catch((err) => log.error("could not record refused transfer", { error: String(err) }));
    throw new TransferError(
      access.reason === "unverified"
        ? "This device only accepts transfers from listed addresses, and this server cannot verify yours (TRUSTED_PROXIES)"
        : `Transfers for this device are not allowed from ${address.ip ?? "this address"}`,
      403,
    );
  }
  const claimed = await prisma.fileTransfer.updateMany({
    where: {
      id,
      tokenUsedAt: null,
      status: TransferStatus.PENDING,
      expiresAt: { gt: new Date() },
    },
    data: { tokenUsedAt: new Date(), status: TransferStatus.IN_PROGRESS },
  });
  if (claimed.count !== 1) throw new TransferError("Transfer token already used or expired", 410);
  await notify(transfer.device.deviceId, transfer.id, TransferStatus.IN_PROGRESS);
  return transfer;
}

/** Agent side of a push: hands over the staged file. */
export async function openStagedForAgent(id: string, token: string, address: ClientAddress) {
  const transfer = await redeem(id, token, TransferDirection.PUSH, address);
  const file = storagePath(transfer.storageKey!);
  const { size } = await stat(file);
  return { stream: createReadStream(file), size };
}

/** Agent side of a pull: stores the uploaded body. */
export async function receiveFromAgent(
  id: string,
  token: string,
  body: ReadableStream<Uint8Array>,
  address: ClientAddress,
) {
  const transfer = await redeem(id, token, TransferDirection.PULL, address);
  try {
    const stored = await storeStream(body, maxTransferBytes());
    await prisma.fileTransfer.update({
      where: { id },
      data: { storageKey: stored.key, size: BigInt(stored.size), sha256: stored.sha256 },
    });
    return stored;
  } catch (err) {
    await fail(id, transfer.device.deviceId, err instanceof Error ? err.message : "Upload failed");
    throw err;
  }
}

async function fail(id: string, publicDeviceId: string, error: string) {
  const t = await prisma.fileTransfer.update({
    where: { id },
    data: { status: TransferStatus.FAILED, error, finishedAt: new Date() },
    select: { storageKey: true },
  });
  await removeStored(t.storageKey);
  await prisma.fileTransfer.update({ where: { id }, data: { storageKey: null } });
  await notify(publicDeviceId, id, TransferStatus.FAILED);
}

async function notify(publicDeviceId: string, transferId: string, status: TransferStatus) {
  await publish(deviceChannel(publicDeviceId), {
    type: "transfer.updated",
    deviceId: publicDeviceId,
    transferId,
    status,
  });
}

/**
 * Worker hook for a terminal result. The agent's digest arrives over the
 * broker's TLS, so a match proves the HTTP leg delivered the intended bytes.
 */
export async function completeTransfer(publicDeviceId: string, payload: ResultPayload) {
  const t = await prisma.fileTransfer.findUnique({
    where: { commandId: payload.id },
    select: { id: true, direction: true, sha256: true, storageKey: true, status: true },
  });
  if (!t) return;
  if (t.status !== TransferStatus.PENDING && t.status !== TransferStatus.IN_PROGRESS) return;

  if (payload.status !== "completed") {
    await fail(t.id, publicDeviceId, payload.error ?? `Agent reported ${payload.status ?? "failure"}`);
    return;
  }

  const verified = Boolean(t.sha256 && payload.sha256 && payload.sha256 === t.sha256 && t.storageKey);
  if (!verified) {
    const error = "Checksum reported by the device does not match the transferred file";
    log.error("file transfer checksum mismatch", { transferId: t.id, deviceId: publicDeviceId });
    await prisma.command.update({
      where: { id: payload.id },
      data: { status: CommandStatus.FAILED, error },
    });
    await fail(t.id, publicDeviceId, error);
    return;
  }

  const push = t.direction === TransferDirection.PUSH;
  await prisma.fileTransfer.update({
    where: { id: t.id },
    data: {
      status: TransferStatus.COMPLETED,
      finishedAt: new Date(),
      // A pushed file has done its job once on the device.
      ...(push ? { storageKey: null } : {}),
    },
  });
  if (push) await removeStored(t.storageKey);
  await notify(publicDeviceId, t.id, TransferStatus.COMPLETED);
}

/**
 * A pulled file, for download by a team member. The same role rule as
 * pulling it: a role with a command allowlist never moves files, including
 * one a colleague pulled (it could fetch /etc/shadow that way).
 */
export async function openDownload(actor: Actor, transferId: string) {
  await assertTransferAllowed(actor, "FILE_PULL");
  const t = await prisma.fileTransfer.findFirst({
    where: {
      id: transferId,
      teamId: actor.teamId,
      direction: TransferDirection.PULL,
      status: TransferStatus.COMPLETED,
      storageKey: { not: null },
    },
    select: { id: true, remotePath: true, storageKey: true, device: { select: { deviceId: true } } },
  });
  if (!t) throw new TransferError("File not found or no longer stored", 404);
  const file = storagePath(t.storageKey!);
  const { size } = await stat(file);
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.FILE_DOWNLOADED,
      targetType: "device",
      targetId: t.device.deviceId,
      metadata: { transferId: t.id, path: t.remotePath },
    },
  });
  return { stream: createReadStream(file), size, name: path.posix.basename(t.remotePath) };
}

export async function listTransfers(teamId: string, deviceInternalId: string, take = 50) {
  const rows = await prisma.fileTransfer.findMany({
    where: { teamId, deviceId: deviceInternalId },
    orderBy: { createdAt: "desc" },
    take,
    select: {
      id: true,
      direction: true,
      remotePath: true,
      size: true,
      sha256: true,
      status: true,
      error: true,
      storageKey: true,
      createdAt: true,
      finishedAt: true,
      user: { select: { name: true, email: true } },
    },
  });
  return rows.map(({ storageKey, size, user, ...r }) => ({
    ...r,
    size: size === null ? null : Number(size),
    downloadable: r.direction === TransferDirection.PULL && r.status === TransferStatus.COMPLETED && Boolean(storageKey),
    by: user.name ?? user.email,
  }));
}

/**
 * Worker housekeeping: expire transfers nobody picked up, and delete stored
 * copies past the retention window.
 */
export async function pruneTransfers() {
  const now = Date.now();
  const stale = await prisma.fileTransfer.findMany({
    where: {
      OR: [
        { status: TransferStatus.PENDING, expiresAt: { lt: new Date(now) } },
        // The agent redeemed the token, then never reported: it died or lost
        // the broker mid-transfer.
        {
          status: TransferStatus.IN_PROGRESS,
          createdAt: { lt: new Date(now - TOKEN_TTL_MS - TRANSFER_TIMEOUT_MS - 60_000) },
        },
        {
          storageKey: { not: null },
          createdAt: { lt: new Date(now - env.FILE_TRANSFER_RETENTION_HOURS * 3_600_000) },
        },
      ],
    },
    select: { id: true, status: true, storageKey: true },
    take: 500,
  });
  for (const t of stale) {
    await removeStored(t.storageKey);
    const next =
      t.status === TransferStatus.IN_PROGRESS
        ? { status: TransferStatus.FAILED, error: "No result from the device", finishedAt: new Date() }
        : t.status === TransferStatus.PENDING
          ? { status: TransferStatus.EXPIRED, finishedAt: new Date() }
          : t.status === TransferStatus.COMPLETED
            ? { status: TransferStatus.EXPIRED }
            : {};
    await prisma.fileTransfer.update({ where: { id: t.id }, data: { storageKey: null, ...next } });
  }
  if (stale.length) log.info("pruned file transfers", { count: stale.length });
}
