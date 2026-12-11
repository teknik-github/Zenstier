import "server-only";

/** Public JSON shapes for the REST API. Internal cuids never leave the server. */

export function serializeDevice(d: {
  deviceId: string;
  name: string;
  status: string;
  lastSeenAt: Date | null;
  hostname: string | null;
  osName: string | null;
  osVersion: string | null;
  kernel: string | null;
  arch: string | null;
  agentVersion: string | null;
  group?: { id: string; name: string } | null;
  facts?: {
    collectedAt: Date | null;
    pendingUpdates: number;
    securityUpdates: number;
    packagesTotal: number;
  } | null;
}) {
  return {
    deviceId: d.deviceId,
    name: d.name,
    status: d.status,
    lastSeenAt: d.lastSeenAt?.toISOString() ?? null,
    hostname: d.hostname,
    os: { name: d.osName, version: d.osVersion, kernel: d.kernel, arch: d.arch },
    agentVersion: d.agentVersion,
    group: d.group ? { id: d.group.id, name: d.group.name } : null,
    inventory: d.facts?.collectedAt
      ? {
          collectedAt: d.facts.collectedAt.toISOString(),
          pendingUpdates: d.facts.pendingUpdates,
          securityUpdates: d.facts.securityUpdates,
          packagesTotal: d.facts.packagesTotal,
        }
      : null,
  };
}

export function serializeCommand(c: {
  id: string;
  batchId: string | null;
  command: string;
  status: string;
  exitCode: number | null;
  stdout: string | null;
  stderr: string | null;
  truncated: boolean;
  error: string | null;
  timeoutMs: number;
  createdAt: Date;
  dispatchedAt: Date | null;
  startedAt: Date | null;
  finishedAt: Date | null;
  durationMs: number | null;
  device: { deviceId: string; name: string };
}) {
  return {
    commandId: c.id,
    batchId: c.batchId,
    device: { deviceId: c.device.deviceId, name: c.device.name },
    command: c.command,
    status: c.status,
    finished: !["PENDING", "DISPATCHED", "RUNNING"].includes(c.status),
    exitCode: c.exitCode,
    stdout: c.stdout,
    stderr: c.stderr,
    truncated: c.truncated,
    error: c.error,
    timeoutMs: c.timeoutMs,
    createdAt: c.createdAt.toISOString(),
    dispatchedAt: c.dispatchedAt?.toISOString() ?? null,
    startedAt: c.startedAt?.toISOString() ?? null,
    finishedAt: c.finishedAt?.toISOString() ?? null,
    durationMs: c.durationMs,
  };
}

export const COMMAND_SELECT = {
  id: true,
  batchId: true,
  command: true,
  status: true,
  exitCode: true,
  stdout: true,
  stderr: true,
  truncated: true,
  error: true,
  timeoutMs: true,
  createdAt: true,
  dispatchedAt: true,
  startedAt: true,
  finishedAt: true,
  durationMs: true,
  device: { select: { deviceId: true, name: true } },
} as const;

export const DEVICE_INCLUDE = {
  group: { select: { id: true, name: true } },
  facts: {
    select: {
      collectedAt: true,
      pendingUpdates: true,
      securityUpdates: true,
      packagesTotal: true,
    },
  },
} as const;
