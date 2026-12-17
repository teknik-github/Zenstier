import "server-only";
import { createHash } from "node:crypto";
import { DeviceStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  dispatchCommand,
  type DispatchOrigin,
} from "@/server/modules/commands/command.service";
import type { HeldForApproval } from "@/server/modules/approvals/approval.gate";
import { requestFacts } from "@/server/modules/devices/facts.service";
import {
  buildHostAccessScripts,
  defaultKeysFile,
  hostAccessOpSchema,
  parsePublicKey,
  type HostAccessOp,
  type KeyOptions,
  HOST_ACCESS_TIMEOUT_MS,
} from "@/lib/host-access";
import type { HostAccessFacts } from "@/lib/protocol";
import { hostAccessFrom } from "./host-access-facts";

export { hostAccessFrom };

const log = logger.child({ module: "host-access" });

export class HostAccessError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HostAccessError";
  }
}

/**
 * The change touches root (or a uid 0 account) or would leave an account
 * without any key on some device, and the caller has not confirmed that.
 * Nothing was sent.
 */
export class HostAccessConfirmError extends Error {
  constructor(
    readonly root: string[],
    readonly lastKey: string[],
  ) {
    super(
      [
        root.length ? `touches root on ${root.join(", ")}` : null,
        lastKey.length ? `removes the last key of ${lastKey.join(", ")}` : null,
      ]
        .filter(Boolean)
        .join("; ") + ". Confirm to continue.",
    );
    this.name = "HostAccessConfirmError";
  }
}

export interface Confirmations {
  root?: boolean;
  lastKey?: boolean;
}

export interface HostAccessOutcome {
  description: string;
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
  /** Batches the approval policy held instead of dispatching. */
  approvals: HeldForApproval[];
}

/** "SHA256:…" of a base64 key blob, as ssh-keygen -l prints it. */
export function fingerprintOf(blob: string): string {
  const digest = createHash("sha256").update(Buffer.from(blob, "base64")).digest("base64");
  return `SHA256:${digest.replace(/=+$/, "")}`;
}

interface DeviceRow {
  deviceId: string;
  name: string;
  status: DeviceStatus;
  facts: { hostAccess: unknown } | null;
}

async function teamDevices(teamId: string, deviceIds: string[] | null): Promise<DeviceRow[]> {
  // Resolved within the team, so another team's device id does not match.
  return prisma.device.findMany({
    where: { teamId, ...(deviceIds ? { deviceId: { in: deviceIds } } : {}) },
    select: { deviceId: true, name: true, status: true, facts: { select: { hostAccess: true } } },
    orderBy: { name: "asc" },
  });
}

function isRoot(ha: HostAccessFacts, user: string): boolean {
  return user === "root" || ha.users.some((u) => u.name === user && u.uid === 0);
}

interface Planned {
  deviceId: string;
  op: HostAccessOp;
  fingerprint?: string;
}

/**
 * Builds and dispatches the planned per-device operations. Devices whose
 * scripts come out identical share a batch; every batch goes through
 * `dispatchCommand`, so role allowlists, the approval policy, rate limits,
 * history and audit all apply. The batch carries the description, which is
 * how the worker knows to refresh the inventory afterwards.
 */
async function dispatchPlanned(
  userId: string,
  teamId: string,
  planned: Planned[],
  skipped: HostAccessOutcome["skipped"],
  origin: Pick<DispatchOrigin, "reason" | "apiTokenId">,
): Promise<HostAccessOutcome> {
  const byScript = new Map<string, { description: string; deviceIds: string[] }>();
  for (const p of planned) {
    try {
      for (const built of buildHostAccessScripts(p.op, { fingerprint: p.fingerprint })) {
        const entry = byScript.get(built.script) ?? { description: built.description, deviceIds: [] };
        entry.deviceIds.push(p.deviceId);
        byScript.set(built.script, entry);
      }
    } catch (err) {
      skipped.push({ deviceId: p.deviceId, reason: err instanceof Error ? err.message : "could not build the change" });
    }
  }
  if (byScript.size === 0) {
    const reasons = [...new Set(skipped.map((s) => s.reason))].join("; ");
    throw new HostAccessError(`Nothing to change${reasons ? `: ${reasons}` : ""}`);
  }

  const outcome: HostAccessOutcome = {
    description: [...byScript.values()][0]!.description,
    dispatched: [],
    skipped,
    approvals: [],
  };
  let firstError: Error | null = null;
  for (const [script, group] of byScript) {
    try {
      const result = await dispatchCommand(
        userId,
        teamId,
        {
          command: script,
          deviceIds: group.deviceIds,
          groupId: null,
          timeoutMs: HOST_ACCESS_TIMEOUT_MS,
          useBroadcastTopic: false,
        },
        { ...origin, hostAccess: group.description },
      );
      if (result.approval) outcome.approvals.push(result.approval);
      outcome.dispatched.push(...result.dispatched);
      outcome.skipped.push(...result.skipped);
    } catch (err) {
      // One batch failing (rate limit, allowlist) must not hide the others.
      firstError ??= err as Error;
      const reason = err instanceof Error ? err.message : "dispatch failed";
      for (const deviceId of group.deviceIds) outcome.skipped.push({ deviceId, reason });
    }
  }
  if (outcome.dispatched.length === 0 && outcome.approvals.length === 0 && firstError) throw firstError;
  log.info("host access change dispatched", {
    batches: byScript.size,
    devices: outcome.dispatched.length,
    held: outcome.approvals.length,
    skipped: outcome.skipped.length,
  });
  return outcome;
}

// ── Revoke ───────────────────────────────────────────────────────────────────

export interface RevokeInput {
  fingerprint: string;
  /** Public device ids; null means every device in the team that carries it. */
  deviceIds: string[] | null;
  /** Only these accounts; empty means every account that carries it. */
  users: string[];
  confirm: Confirmations;
}

/**
 * Removes a key, identified by fingerprint, from the accounts that carry it
 * according to each device's last inventory. The key text that the script
 * matches is taken from that inventory and re-validated; its fingerprint is
 * recomputed here, so a report cannot make a removal match a different key.
 */
export async function revokeKey(
  userId: string,
  teamId: string,
  input: RevokeInput,
  origin: Pick<DispatchOrigin, "reason" | "apiTokenId"> = {},
): Promise<HostAccessOutcome> {
  if (input.deviceIds && input.deviceIds.length === 0) throw new HostAccessError("Select at least one device");
  const devices = await teamDevices(teamId, input.deviceIds);
  if (devices.length === 0) throw new HostAccessError("No matching devices in this team");

  const skipped: HostAccessOutcome["skipped"] = [];
  const planned: Planned[] = [];
  const needRoot: string[] = [];
  const needLast: string[] = [];
  const onlyUsers = new Set(input.users);

  for (const d of devices) {
    const ha = hostAccessFrom(d.facts?.hostAccess);
    if (!ha) {
      if (input.deviceIds) skipped.push({ deviceId: d.deviceId, reason: "no SSH key inventory yet" });
      continue;
    }
    const matches = ha.keys.filter(
      (k) => k.fingerprint === input.fingerprint && (onlyUsers.size === 0 || onlyUsers.has(k.user)),
    );
    if (matches.length === 0) {
      if (input.deviceIds) skipped.push({ deviceId: d.deviceId, reason: "the key is not on this device" });
      continue;
    }
    if (d.status !== DeviceStatus.ONLINE) {
      skipped.push({ deviceId: d.deviceId, reason: "offline" });
      continue;
    }
    const k0 = matches[0]!;
    if (fingerprintOf(k0.blob) !== input.fingerprint) {
      skipped.push({ deviceId: d.deviceId, reason: "the reported key does not match its fingerprint" });
      continue;
    }
    const byUser = new Map<string, Set<string>>();
    for (const k of matches) {
      const files = byUser.get(k.user) ?? new Set<string>();
      files.add(k.file);
      byUser.set(k.user, files);
    }
    const targets = [];
    let problem: string | null = null;
    for (const [user, files] of byUser) {
      const account = ha.users.find((u) => u.name === user);
      if (!account?.home) {
        problem = `account ${user} is not in the inventory`;
        break;
      }
      targets.push({ user, home: account.home, files: [...files] });
      if (isRoot(ha, user)) needRoot.push(`${user}@${d.name}`);
      const remaining = ha.keys.filter((k) => k.user === user && k.fingerprint !== input.fingerprint).length;
      if (remaining === 0 && !ha.keys_truncated) needLast.push(`${user}@${d.name}`);
    }
    if (problem) {
      skipped.push({ deviceId: d.deviceId, reason: problem });
      continue;
    }
    const parsed = hostAccessOpSchema.safeParse({ op: "key_remove", keyType: k0.type, blob: k0.blob, targets });
    if (!parsed.success) {
      skipped.push({
        deviceId: d.deviceId,
        reason: `cannot manage this key here: ${parsed.error.issues[0]?.message ?? "invalid"}`,
      });
      continue;
    }
    planned.push({ deviceId: d.deviceId, op: parsed.data, fingerprint: input.fingerprint });
  }

  if (planned.length === 0) {
    const reasons = [...new Set(skipped.map((s) => s.reason))].join("; ");
    throw new HostAccessError(reasons ? `Nothing to revoke: ${reasons}` : "No device carries this key");
  }
  const root = input.confirm.root ? [] : needRoot;
  const last = input.confirm.lastKey ? [] : needLast;
  if (root.length || last.length) throw new HostAccessConfirmError(root, last);
  return dispatchPlanned(userId, teamId, planned, skipped, origin);
}

// ── Add ──────────────────────────────────────────────────────────────────────

export interface AddInput {
  deviceIds: string[];
  user: string;
  publicKey: string;
  options: KeyOptions;
  confirm: Confirmations;
}

/**
 * Adds a public key to an account on each selected device, in the file sshd
 * reads first (AuthorizedKeysFile, default ~/.ssh/authorized_keys). The
 * account must exist in the device's last inventory.
 */
export async function addKey(
  userId: string,
  teamId: string,
  input: AddInput,
  origin: Pick<DispatchOrigin, "reason" | "apiTokenId"> = {},
): Promise<HostAccessOutcome> {
  const key = parsePublicKey(input.publicKey);
  if (!key.ok) throw new HostAccessError(key.error);
  if (input.deviceIds.length === 0) throw new HostAccessError("Select at least one device");
  const devices = await teamDevices(teamId, input.deviceIds);
  if (devices.length === 0) throw new HostAccessError("No matching devices in this team");
  const fingerprint = fingerprintOf(key.key.blob);

  const skipped: HostAccessOutcome["skipped"] = [];
  const planned: Planned[] = [];
  const needRoot: string[] = [];
  for (const d of devices) {
    if (d.status !== DeviceStatus.ONLINE) {
      skipped.push({ deviceId: d.deviceId, reason: "offline" });
      continue;
    }
    const ha = hostAccessFrom(d.facts?.hostAccess);
    if (!ha) {
      skipped.push({ deviceId: d.deviceId, reason: "no account inventory yet; refresh the inventory first" });
      continue;
    }
    const account = ha.users.find((u) => u.name === input.user);
    if (!account?.home) {
      skipped.push({ deviceId: d.deviceId, reason: `no account named ${input.user}` });
      continue;
    }
    if (ha.keys.some((k) => k.user === input.user && k.fingerprint === fingerprint)) {
      skipped.push({ deviceId: d.deviceId, reason: `${input.user} already has this key` });
      continue;
    }
    const file = defaultKeysFile(account.name, account.home, account.uid, ha.sshd?.installed ? ha.sshd.authorized_keys_file : undefined);
    if (!file) {
      skipped.push({ deviceId: d.deviceId, reason: "sshd's AuthorizedKeysFile gives no usable path for this account" });
      continue;
    }
    if (isRoot(ha, input.user)) needRoot.push(`${input.user}@${d.name}`);
    const parsed = hostAccessOpSchema.safeParse({
      op: "key_add",
      user: account.name,
      home: account.home,
      file,
      keyType: key.key.keyType,
      blob: key.key.blob,
      comment: key.key.comment,
      options: input.options,
    });
    if (!parsed.success) {
      skipped.push({ deviceId: d.deviceId, reason: parsed.error.issues[0]?.message ?? "invalid change" });
      continue;
    }
    planned.push({ deviceId: d.deviceId, op: parsed.data, fingerprint });
  }
  if (planned.length === 0) {
    const reasons = [...new Set(skipped.map((s) => s.reason))].join("; ");
    throw new HostAccessError(`Nothing to add: ${reasons}`);
  }
  if (needRoot.length && !input.confirm.root) throw new HostAccessConfirmError(needRoot, []);
  return dispatchPlanned(userId, teamId, planned, skipped, origin);
}

// ── Lock ─────────────────────────────────────────────────────────────────────

/** Locks (or unlocks) a local account on the selected devices. Never uid 0. */
export async function setAccountLock(
  userId: string,
  teamId: string,
  input: { deviceIds: string[]; user: string; lock: boolean },
  origin: Pick<DispatchOrigin, "reason" | "apiTokenId"> = {},
): Promise<HostAccessOutcome> {
  if (input.deviceIds.length === 0) throw new HostAccessError("Select at least one device");
  const devices = await teamDevices(teamId, input.deviceIds);
  if (devices.length === 0) throw new HostAccessError("No matching devices in this team");
  const skipped: HostAccessOutcome["skipped"] = [];
  const planned: Planned[] = [];
  for (const d of devices) {
    if (d.status !== DeviceStatus.ONLINE) {
      skipped.push({ deviceId: d.deviceId, reason: "offline" });
      continue;
    }
    const ha = hostAccessFrom(d.facts?.hostAccess);
    const account = ha?.users.find((u) => u.name === input.user);
    if (!ha || !account) {
      skipped.push({ deviceId: d.deviceId, reason: `no account named ${input.user}` });
      continue;
    }
    if (account.uid === 0) {
      skipped.push({ deviceId: d.deviceId, reason: "accounts with uid 0 are never locked from here" });
      continue;
    }
    const parsed = hostAccessOpSchema.safeParse({ op: "user_lock", user: account.name, lock: input.lock });
    if (!parsed.success) {
      skipped.push({ deviceId: d.deviceId, reason: parsed.error.issues[0]?.message ?? "invalid change" });
      continue;
    }
    planned.push({ deviceId: d.deviceId, op: parsed.data });
  }
  if (planned.length === 0) {
    const reasons = [...new Set(skipped.map((s) => s.reason))].join("; ");
    throw new HostAccessError(`Nothing to change: ${reasons}`);
  }
  return dispatchPlanned(userId, teamId, planned, skipped, origin);
}

// ── After a change ───────────────────────────────────────────────────────────

/**
 * Called by the worker for every terminal command result. When the command
 * was a host access change, asks the device for a fresh inventory so the
 * Access tab and the key index show the new state.
 */
export async function refreshFactsAfterHostAccess(publicDeviceId: string, commandId: string) {
  try {
    const command = await prisma.command.findUnique({
      where: { id: commandId },
      select: {
        batch: { select: { hostAccessOp: true } },
        device: { select: { id: true, deviceId: true } },
      },
    });
    if (!command?.batch?.hostAccessOp) return;
    if (command.device.deviceId !== publicDeviceId) return;
    await requestFacts(command.device);
    log.info("inventory requested after host access change", { deviceId: publicDeviceId });
  } catch (err) {
    log.warn("could not request inventory after host access change", {
      deviceId: publicDeviceId,
      error: String(err),
    });
  }
}

// ── Team-wide key index ──────────────────────────────────────────────────────

export interface KeyLocation {
  deviceId: string;
  deviceName: string;
  online: boolean;
  user: string;
  file: string;
  comment: string;
  options: string[];
  /** The account is root or has uid 0. */
  root: boolean;
}

export interface IndexedKey {
  fingerprint: string;
  type: string;
  comments: string[];
  locations: KeyLocation[];
}

/**
 * Every key in the team's inventories, by fingerprint: which hosts and
 * accounts carry it. Answers "where is Bob's key?".
 */
export async function listKeyIndex(teamId: string): Promise<{
  keys: IndexedKey[];
  devices: { deviceId: string; name: string; online: boolean; reported: boolean; truncated: boolean; collectedAt: Date | null }[];
}> {
  const rows = await prisma.device.findMany({
    where: { teamId },
    orderBy: { name: "asc" },
    select: {
      deviceId: true,
      name: true,
      status: true,
      facts: { select: { hostAccess: true, collectedAt: true } },
    },
  });
  const index = new Map<string, IndexedKey>();
  const devices = [];
  for (const d of rows) {
    const ha = hostAccessFrom(d.facts?.hostAccess);
    const online = d.status === DeviceStatus.ONLINE;
    devices.push({
      deviceId: d.deviceId,
      name: d.name,
      online,
      reported: ha !== null,
      truncated: ha?.keys_truncated ?? false,
      collectedAt: d.facts?.collectedAt ?? null,
    });
    if (!ha) continue;
    for (const k of ha.keys) {
      const entry = index.get(k.fingerprint) ?? { fingerprint: k.fingerprint, type: k.type, comments: [], locations: [] };
      if (k.comment && !entry.comments.includes(k.comment) && entry.comments.length < 10) entry.comments.push(k.comment);
      entry.locations.push({
        deviceId: d.deviceId,
        deviceName: d.name,
        online,
        user: k.user,
        file: k.file,
        comment: k.comment ?? "",
        options: k.options,
        root: isRoot(ha, k.user),
      });
      index.set(k.fingerprint, entry);
    }
  }
  const keys = [...index.values()].sort(
    (a, b) => b.locations.length - a.locations.length || (a.comments[0] ?? "").localeCompare(b.comments[0] ?? ""),
  );
  return { keys, devices };
}
