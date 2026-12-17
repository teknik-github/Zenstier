/**
 * Decisions for staged agent rollouts: who is in scope, who goes next, when a
 * device counts as updated, and when to halt.
 *
 * Pure and free of imports, so the worker driver, the dashboard and the unit
 * tests (`node --experimental-strip-types src/lib/rollout-plan.test.mjs`)
 * share one implementation. Times are epoch milliseconds.
 */

export type RolloutDeviceState = "PENDING" | "SENT" | "SUCCEEDED" | "FAILED" | "SKIPPED";

/** Wave 0 is the canary; waves 1.. follow it. */
export const CANARY_WAVE = 0;

export const ROLLOUT_LIMITS = {
  canaryCount: { min: 1, max: 100 },
  canaryPercent: { min: 1, max: 50 },
  waveSize: { min: 1, max: 1000 },
  waveIntervalMinutes: { min: 0, max: 24 * 60 },
  failureThresholdPercent: { min: 0, max: 100 },
  updateTimeoutMinutes: { min: 2, max: 120 },
  soakMinutes: { min: 0, max: 24 * 60 },
} as const;

// ── Versions ────────────────────────────────────────────────────────────────

function parse(v: string | null | undefined): [number, number, number] | null {
  if (!v) return null;
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/**
 * -1, 0 or 1 by MAJOR.MINOR.PATCH, the agent's own rule; null when either
 * side does not parse.
 */
export function compareVersions(a: string | null, b: string | null): number | null {
  const x = parse(a);
  const y = parse(b);
  if (!x || !y) return null;
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i]! > y[i]! ? 1 : -1;
  return 0;
}

/** True when `version` is the target or newer. Unparsable is never "at". */
export function isAtLeast(version: string | null, target: string): boolean {
  const c = compareVersions(version, target);
  return c !== null && c >= 0;
}

// ── Scope ───────────────────────────────────────────────────────────────────

/** The signed release per arch that a rollout installs, fixed at creation. */
export type RolloutTargets = Record<string, { version: string; sha256: string }>;

export type Classification =
  | { state: "PENDING"; targetVersion: string }
  | { state: "SKIPPED"; reason: string; targetVersion: string | null };

/** Whether a device takes part in a rollout to `targets`, and if not, why. */
export function classifyDevice(
  device: { arch: string | null; agentVersion: string | null },
  targets: RolloutTargets,
): Classification {
  if (!device.arch) {
    return { state: "SKIPPED", reason: "Architecture not reported yet", targetVersion: null };
  }
  const target = targets[device.arch];
  if (!target) {
    return {
      state: "SKIPPED",
      reason: `No signed release for ${device.arch}`,
      targetVersion: null,
    };
  }
  const c = compareVersions(device.agentVersion, target.version);
  if (c === null) {
    return {
      state: "SKIPPED",
      reason: `Agent version ${device.agentVersion ?? "unknown"} cannot be compared`,
      targetVersion: target.version,
    };
  }
  if (c >= 0) {
    return {
      state: "SKIPPED",
      reason: `Already on ${device.agentVersion}`,
      targetVersion: target.version,
    };
  }
  return { state: "PENDING", targetVersion: target.version };
}

/**
 * The canary size: a count, or a percentage of the eligible devices rounded
 * up. Always at least one device and never more than there are.
 */
export function resolveCanaryCount(
  canary: { count: number } | { percent: number },
  eligible: number,
): number {
  if (eligible <= 0) return 0;
  const raw =
    "percent" in canary ? Math.ceil((eligible * canary.percent) / 100) : canary.count;
  return Math.min(eligible, Math.max(1, raw));
}

// ── Per-device progress ─────────────────────────────────────────────────────

/** Command statuses that mean the agent did not install the update. */
const COMMAND_FAILURES = new Set(["FAILED", "TIMEOUT", "CANCELED"]);

export interface SentDeviceObservation {
  /** Status of the update_agent command row, if it exists yet. */
  commandStatus: string | null;
  commandError: string | null;
  deviceStatus: string;
  agentVersion: string | null;
  sessionId: string | null;
  targetVersion: string;
  sentAt: number;
  /** When the device was first seen online on the target; starts the soak. */
  upgradedAt: number | null;
  upgradedSessionId: string | null;
  now: number;
  updateTimeoutMs: number;
  soakMs: number;
  /**
   * An automatic rollback of this target the device reported after the
   * update was sent (agent/internal/update), or null.
   */
  rollback?: { fromVersion: string; reason: string } | null;
}

export type SentDeviceDecision =
  | { kind: "wait" }
  | { kind: "upgraded"; sessionId: string | null }
  | { kind: "succeeded" }
  | { kind: "failed"; error: string };

function minutes(ms: number) {
  const m = Math.round(ms / 60_000);
  return `${m} minute${m === 1 ? "" : "s"}`;
}

/**
 * Advances one device the update was sent to.
 *
 * Success is observed, not reported: the agent restarts into the new binary
 * and its next `online` carries the new version. It must then stay online in
 * that same agent process (same session id) for the soak period, which is
 * what catches a binary that installs but crash-loops.
 *
 * The version is checked before the command status, because the result of
 * an update that did install can be lost in the restart and reaped as a
 * timeout.
 */
export function evaluateSentDevice(o: SentDeviceObservation): SentDeviceDecision {
  // The agent's own verdict beats every inference below: it names the cause,
  // and arrives before the update timeout would.
  if (o.rollback) {
    return {
      kind: "failed",
      error: `Rolled back automatically to ${o.rollback.fromVersion}: ${o.rollback.reason}`,
    };
  }

  const online = o.deviceStatus === "ONLINE";
  const onTarget = isAtLeast(o.agentVersion, o.targetVersion);

  if (o.upgradedAt === null) {
    if (online && onTarget) {
      return o.soakMs <= 0 ? { kind: "succeeded" } : { kind: "upgraded", sessionId: o.sessionId };
    }
    if (o.commandStatus && COMMAND_FAILURES.has(o.commandStatus)) {
      const why = o.commandError ? `: ${o.commandError}` : "";
      return { kind: "failed", error: `Update ${o.commandStatus.toLowerCase()}${why}` };
    }
    if (o.now - o.sentAt >= o.updateTimeoutMs) {
      const seen = online
        ? `still reports ${o.agentVersion ?? "an unknown version"}`
        : "has not reconnected";
      return {
        kind: "failed",
        error: `Not back on ${o.targetVersion} within ${minutes(o.updateTimeoutMs)} (${seen})`,
      };
    }
    return { kind: "wait" };
  }

  if (!online) return { kind: "failed", error: "Went offline during the soak period" };
  if (o.upgradedSessionId && o.sessionId && o.sessionId !== o.upgradedSessionId) {
    return { kind: "failed", error: "Agent restarted during the soak period" };
  }
  if (!onTarget) {
    return {
      kind: "failed",
      error: `Reverted to ${o.agentVersion ?? "an unknown version"} during the soak period`,
    };
  }
  if (o.now - o.upgradedAt >= o.soakMs) return { kind: "succeeded" };
  return { kind: "wait" };
}

// ── Waves ───────────────────────────────────────────────────────────────────

export interface RolloutStrategy {
  canaryCount: number;
  waveSize: number;
  waveIntervalMs: number;
  /** A wave halts the rollout when MORE than this share of it fails. */
  failureThresholdPercent: number;
}

export interface PlannerDevice {
  id: string;
  state: RolloutDeviceState;
  /** Set when the update is sent. */
  wave: number | null;
  /** Order within the rollout, fixed at creation. */
  position: number;
  online: boolean;
  finishedAt: number | null;
  /**
   * Outside its maintenance window, for a rollout that only sends inside
   * one. Held devices stay pending and keep the rollout open.
   */
  held?: boolean;
}

export type RolloutStep =
  /**
   * Something is in flight, the interval after the last wave runs, or
   * (`held`) the only devices left are waiting for a maintenance window.
   */
  | { kind: "wait"; until: number | null; held?: boolean }
  | { kind: "send"; wave: number; deviceIds: string[] }
  | { kind: "halt"; reason: string }
  /** Nothing left to send; `skip` are pending devices that are offline. */
  | { kind: "complete"; skip: string[] };

/**
 * Halt rule. Any canary failure halts: the canary exists to find a bad
 * release before it reaches more of the fleet. A later wave halts when more
 * than `thresholdPercent` of it failed, so 0 means any failure.
 */
export function shouldHalt(
  wave: number,
  failed: number,
  size: number,
  thresholdPercent: number,
): boolean {
  if (failed <= 0 || size <= 0) return false;
  if (wave === CANARY_WAVE) return true;
  return failed * 100 > thresholdPercent * size;
}

function waveName(wave: number) {
  return wave === CANARY_WAVE ? "the canary" : `wave ${wave}`;
}

/**
 * What a running rollout does next.
 *
 * A wave is sent only once the previous one has settled (no device still
 * SENT) and the wave interval has passed since its last device settled. The
 * halt rule is checked first and does not wait for the wave to settle: the
 * failure count can only grow.
 *
 * Each wave is drawn from pending devices that are online at that moment, in
 * creation order. Offline devices stay pending and join a later wave if they
 * come back; whatever is still offline when nothing else is left is skipped.
 * Online devices held outside their maintenance window are never sent to and
 * never skipped: the rollout waits for their window.
 */
export function planNextStep(
  strategy: RolloutStrategy,
  devices: PlannerDevice[],
  now: number,
): RolloutStep {
  let current: number | null = null;
  for (const d of devices) {
    if (d.wave !== null && (current === null || d.wave > current)) current = d.wave;
  }

  if (current !== null) {
    const inWave = devices.filter((d) => d.wave === current);
    const failed = inWave.filter((d) => d.state === "FAILED").length;
    if (shouldHalt(current, failed, inWave.length, strategy.failureThresholdPercent)) {
      return {
        kind: "halt",
        reason: `${failed} of ${inWave.length} device${inWave.length === 1 ? "" : "s"} in ${waveName(current)} failed`,
      };
    }
    if (inWave.some((d) => d.state === "SENT")) return { kind: "wait", until: null };

    const settledAt = Math.max(0, ...inWave.map((d) => d.finishedAt ?? 0));
    const nextAt = settledAt + strategy.waveIntervalMs;
    if (now < nextAt) return { kind: "wait", until: nextAt };
  }

  const pending = devices
    .filter((d) => d.state === "PENDING")
    .sort((a, b) => a.position - b.position);
  const ready = pending.filter((d) => d.online && !d.held);
  if (ready.length === 0) {
    if (pending.some((d) => d.online && d.held)) return { kind: "wait", until: null, held: true };
    return { kind: "complete", skip: pending.map((d) => d.id) };
  }

  const wave = current === null ? CANARY_WAVE : current + 1;
  const size = wave === CANARY_WAVE ? strategy.canaryCount : strategy.waveSize;
  return {
    kind: "send",
    wave,
    deviceIds: ready.slice(0, Math.max(1, size)).map((d) => d.id),
  };
}
