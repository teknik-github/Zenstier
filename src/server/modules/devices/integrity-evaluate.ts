/**
 * Agent integrity evaluation: a pure function of the stored baseline, a new
 * report and what the server knows about its own update flow.
 *
 * No I/O and no value imports, so it runs under plain Node for its tests
 * (integrity-evaluate.test.mjs); integrity.service.ts persists the result.
 *
 * What counts as legitimate:
 *  - the binary changing to the hash Zenstier sent in update_agent (or a
 *    rollout), or back to the binary that update replaced once the agent has
 *    reported an automatic rollback;
 *  - pins changing to the set the server is configured to deliver, or to a
 *    set the baseline already held as pending.
 * Anything else that differs from the baseline raises a suspicion, which
 * stays until a member accepts the current state. A binary that differs from
 * the signed release for its own version and arch is always suspicious.
 *
 * A root attacker on the host can make the agent report anything; this
 * catches drift and careless tampering, not a determined attacker.
 */
import type { IntegrityReport } from "@/lib/protocol";

export type IntegrityStateName = "OK" | "SUSPECTED";
export type BinaryVerdict = "release" | "unsigned" | "mismatch" | "unknown";

export interface PinEndpointState {
  /** Enforced pins, sorted; empty when the endpoint is not pinned. */
  active: string[];
  /** Delivered sets not yet seen on a connection, each sorted. */
  pending: string[][];
}

/** The comparable part of a report, and the shape of a stored baseline. */
export interface IntegritySnapshot {
  binarySha256: string | null;
  agentVersion: string | null;
  units: { path: string; sha256: string }[];
  configSha256: string | null;
  configMode: string | null;
  configUid: number | null;
  configGid: number | null;
  pins: { broker: PinEndpointState; server: PinEndpointState } | null;
}

export interface ExpectedBinary {
  sha256: string;
  version: string;
  at: string;
}

export interface PreviousBinary {
  sha256: string;
  version: string | null;
  replacedAt: string;
}

export interface EvaluateInput {
  previous: {
    state: IntegrityStateName;
    baseline: IntegritySnapshot;
    reasons: string[];
    expectedBinary: ExpectedBinary | null;
    previousBinary: PreviousBinary | null;
  } | null;
  observed: IntegritySnapshot;
  arch: string | null;
  /** Binary hashes of signed releases for the observed version and arch. */
  releaseHashes: string[];
  /**
   * The agent reported an automatic rollback to the observed version after
   * previousBinary was replaced.
   */
  rollbackRestoredPrevious: boolean;
  /** The pin set the server delivers, if configured. */
  desiredPins: { broker: string[]; server: string[] } | null;
  now: Date;
}

export interface EvaluateOutput {
  state: IntegrityStateName;
  reasons: string[];
  /** Reasons this report raised that were not already recorded. */
  newReasons: string[];
  becameSuspected: boolean;
  baseline: IntegritySnapshot;
  baselineChanged: boolean;
  binaryVerdict: BinaryVerdict;
  expectedBinary: ExpectedBinary | null;
  previousBinary: PreviousBinary | null;
}

const short = (sha: string | null) => (sha ? sha.slice(0, 12) : "unknown");

function sorted(list: string[]): string[] {
  return [...new Set(list)].sort();
}

function sameList(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** Builds the comparable snapshot from a report. */
export function snapshotFromReport(
  report: IntegrityReport,
  agentVersion: string | null,
): IntegritySnapshot {
  const endpoint = (e: NonNullable<IntegrityReport["tls_pins"]>["broker"]): PinEndpointState => ({
    active: sorted(e.pins),
    pending: e.pending.map((p) => sorted(p.pins)),
  });
  return {
    binarySha256: report.binary_sha256 ?? null,
    agentVersion: report.version ?? agentVersion,
    units: [...report.units]
      .map((u) => ({ path: u.path, sha256: u.sha256 }))
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)),
    configSha256: report.config_sha256 ?? null,
    configMode: report.config_mode ?? null,
    configUid: report.config_uid ?? null,
    configGid: report.config_gid ?? null,
    pins: report.tls_pins
      ? { broker: endpoint(report.tls_pins.broker), server: endpoint(report.tls_pins.server) }
      : null,
  };
}

export function binaryVerdict(observed: IntegritySnapshot, releaseHashes: string[]): BinaryVerdict {
  if (!observed.binarySha256) return "unknown";
  if (releaseHashes.length === 0) return "unsigned";
  return releaseHashes.includes(observed.binarySha256) ? "release" : "mismatch";
}

/** Checks that hold without a baseline. */
function absoluteReasons(observed: IntegritySnapshot, verdict: BinaryVerdict, arch: string | null): string[] {
  const out: string[] = [];
  if (verdict === "mismatch") {
    out.push(
      `The running binary (${short(observed.binarySha256)}) does not match the signed release for ${observed.agentVersion ?? "its version"}${arch ? ` (${arch})` : ""}`,
    );
  }
  if (observed.configUid !== null && observed.configUid !== 0) {
    out.push(`The config file is owned by uid ${observed.configUid}, not root`);
  }
  if (observed.configMode && (parseInt(observed.configMode, 8) & 0o077) !== 0) {
    out.push(`The config file is readable by group or others (mode ${observed.configMode})`);
  }
  return out;
}

function diffUnits(base: IntegritySnapshot["units"], seen: IntegritySnapshot["units"]): string[] {
  const out: string[] = [];
  const before = new Map(base.map((u) => [u.path, u.sha256]));
  const after = new Map(seen.map((u) => [u.path, u.sha256]));
  for (const [path, sha] of after) {
    const was = before.get(path);
    if (was === undefined) out.push(`Unit file added: ${path}`);
    else if (was !== sha) out.push(`Unit file changed: ${path}`);
  }
  for (const path of before.keys()) {
    if (!after.has(path)) out.push(`Unit file removed: ${path}`);
  }
  return out;
}

/**
 * Pins of one endpoint. Legitimate: every set, enforced or pending, is the
 * configured one, the baseline's enforced one, or one the baseline held as
 * pending (the agent promotes a pending set when a connection matches it).
 */
function pinsLegit(
  base: PinEndpointState,
  seen: PinEndpointState,
  desired: string[] | null,
): boolean {
  const known = (set: string[]) =>
    (desired !== null && sameList(set, desired)) ||
    sameList(set, base.active) ||
    base.pending.some((p) => sameList(p, set));
  return known(seen.active) && seen.pending.every(known);
}

function samePins(a: PinEndpointState, b: PinEndpointState): boolean {
  return (
    sameList(a.active, b.active) &&
    a.pending.length === b.pending.length &&
    a.pending.every((p, i) => sameList(p, b.pending[i]!))
  );
}

export function evaluateIntegrity(input: EvaluateInput): EvaluateOutput {
  const { observed, previous } = input;
  const verdict = binaryVerdict(observed, input.releaseHashes);
  const reasons = absoluteReasons(observed, verdict, input.arch);

  if (!previous) {
    return {
      state: reasons.length ? "SUSPECTED" : "OK",
      reasons,
      newReasons: reasons,
      becameSuspected: reasons.length > 0,
      baseline: observed,
      baselineChanged: true,
      binaryVerdict: verdict,
      expectedBinary: null,
      previousBinary: null,
    };
  }

  const base = previous.baseline;
  const next: IntegritySnapshot = { ...base, units: [...base.units], pins: base.pins };
  let expectedBinary = previous.expectedBinary;
  let previousBinary = previous.previousBinary;
  let changed = false;

  // Binary.
  if (observed.binarySha256) {
    if (!base.binarySha256) {
      next.binarySha256 = observed.binarySha256;
      next.agentVersion = observed.agentVersion;
      changed = true;
    } else if (observed.binarySha256 !== base.binarySha256) {
      const updated = expectedBinary?.sha256 === observed.binarySha256;
      const rolledBack =
        previousBinary?.sha256 === observed.binarySha256 && input.rollbackRestoredPrevious;
      if (updated || rolledBack) {
        previousBinary = updated
          ? { sha256: base.binarySha256, version: base.agentVersion, replacedAt: input.now.toISOString() }
          : null;
        if (updated) expectedBinary = null;
        next.binarySha256 = observed.binarySha256;
        next.agentVersion = observed.agentVersion;
        changed = true;
      } else {
        reasons.push(
          `The agent binary changed outside an agent update (${base.agentVersion ?? "?"} ${short(base.binarySha256)} → ${observed.agentVersion ?? "?"} ${short(observed.binarySha256)})`,
        );
      }
    }
  }

  // Units.
  reasons.push(...diffUnits(base.units, observed.units));

  // Config.
  if (observed.configSha256 === null) {
    if (base.configSha256 !== null) {
      reasons.push("The configuration could not be read or hashed (is the CA file missing?)");
    }
  } else if (base.configSha256 === null) {
    next.configSha256 = observed.configSha256;
    changed = true;
  } else if (observed.configSha256 !== base.configSha256) {
    reasons.push(
      "Security-relevant configuration changed (broker, server URL, CA or execution limits)",
    );
  }
  for (const [field, label] of [
    ["configMode", "mode"],
    ["configUid", "owner uid"],
    ["configGid", "group gid"],
  ] as const) {
    const was = base[field];
    const now = observed[field];
    if (now === null) continue;
    if (was === null) {
      (next as unknown as Record<string, unknown>)[field] = now;
      changed = true;
    } else if (was !== now) {
      reasons.push(`The config file's ${label} changed (${was} → ${now})`);
    }
  }

  // Pins.
  if (observed.pins) {
    if (!base.pins) {
      next.pins = observed.pins;
      changed = true;
    } else {
      const ok = (["broker", "server"] as const).every((e) =>
        pinsLegit(base.pins![e], observed.pins![e], input.desiredPins ? input.desiredPins[e] : null),
      );
      if (!ok) {
        for (const e of ["broker", "server"] as const) {
          if (!pinsLegit(base.pins[e], observed.pins[e], input.desiredPins ? input.desiredPins[e] : null)) {
            reasons.push(`The ${e} TLS pins changed to a set Zenstier did not deliver`);
          }
        }
      } else if (!samePins(base.pins.broker, observed.pins.broker) || !samePins(base.pins.server, observed.pins.server)) {
        next.pins = observed.pins;
        changed = true;
      }
    }
  }

  const unique = [...new Set(reasons)];
  const newReasons = unique.filter((r) => !previous.reasons.includes(r));
  const state: IntegrityStateName =
    previous.state === "SUSPECTED" || unique.length > 0 ? "SUSPECTED" : "OK";
  const allReasons =
    previous.state === "SUSPECTED" ? [...new Set([...previous.reasons, ...unique])] : unique;

  return {
    state,
    reasons: allReasons,
    newReasons,
    becameSuspected: previous.state === "OK" && state === "SUSPECTED",
    baseline: next,
    baselineChanged: changed,
    binaryVerdict: verdict,
    expectedBinary,
    previousBinary,
  };
}
