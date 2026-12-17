/**
 * Vulnerability matching rules: distro version ordering, which fixed version
 * applies, the findings a scan produces, how they differ from the stored ones,
 * risk acceptance (ignores) and the alert text.
 *
 * Pure; only type imports (tests in match.test.mjs).
 */
import type { PackageKind } from "./ecosystem";
import type { CompactAffected, VulnSeverity } from "./severity";

// ── version ordering ────────────────────────────────────────────────────────

const isDigit = (c: string | undefined) => c !== undefined && c >= "0" && c <= "9";
const isAlpha = (c: string | undefined) => c !== undefined && /[A-Za-z]/.test(c);

/** dpkg's character order: "~" before end before letters before the rest. */
function debOrder(c: string | undefined): number {
  if (c === undefined || isDigit(c)) return 0;
  if (isAlpha(c)) return c.charCodeAt(0);
  if (c === "~") return -1;
  return c.charCodeAt(0) + 256;
}

function debVerrevcmp(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    let firstDiff = 0;
    while ((i < a.length && !isDigit(a[i])) || (j < b.length && !isDigit(b[j]))) {
      const ac = debOrder(a[i]);
      const bc = debOrder(b[j]);
      if (ac !== bc) return ac - bc;
      i++;
      j++;
    }
    while (a[i] === "0") i++;
    while (b[j] === "0") j++;
    while (isDigit(a[i]) && isDigit(b[j])) {
      if (!firstDiff) firstDiff = a.charCodeAt(i) - b.charCodeAt(j);
      i++;
      j++;
    }
    if (isDigit(a[i])) return 1;
    if (isDigit(b[j])) return -1;
    if (firstDiff) return firstDiff;
  }
  return 0;
}

function splitEpoch(v: string): [number, string] {
  const m = /^(\d+):(.*)$/.exec(v);
  return m ? [Number(m[1]), m[2]!] : [0, v];
}

/** Debian version comparison (dpkg --compare-versions). */
export function compareDeb(a: string, b: string): number {
  const [ea, ra] = splitEpoch(a);
  const [eb, rb] = splitEpoch(b);
  if (ea !== eb) return ea - eb;
  const ia = ra.lastIndexOf("-");
  const ib = rb.lastIndexOf("-");
  const ua = ia >= 0 ? ra.slice(0, ia) : ra;
  const ub = ib >= 0 ? rb.slice(0, ib) : rb;
  const c = debVerrevcmp(ua, ub);
  if (c !== 0) return c;
  return debVerrevcmp(ia >= 0 ? ra.slice(ia + 1) : "0", ib >= 0 ? rb.slice(ib + 1) : "0");
}

/** rpmvercmp for one version or release string. */
function rpmvercmp(a: string, b: string): number {
  if (a === b) return 0;
  let i = 0;
  let j = 0;
  const sep = (c: string | undefined) => c !== undefined && !isDigit(c) && !isAlpha(c) && c !== "~" && c !== "^";
  while (i < a.length || j < b.length) {
    while (sep(a[i])) i++;
    while (sep(b[j])) j++;
    if (a[i] === "~" || b[j] === "~") {
      if (a[i] !== "~") return 1;
      if (b[j] !== "~") return -1;
      i++;
      j++;
      continue;
    }
    if (a[i] === "^" || b[j] === "^") {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (a[i] !== "^") return 1;
      if (b[j] !== "^") return -1;
      i++;
      j++;
      continue;
    }
    if (!(i < a.length && j < b.length)) break;
    const s1 = i;
    const s2 = j;
    const numeric = isDigit(a[i]);
    if (numeric) {
      while (isDigit(a[i])) i++;
      while (isDigit(b[j])) j++;
    } else {
      while (isAlpha(a[i])) i++;
      while (isAlpha(b[j])) j++;
    }
    let seg1 = a.slice(s1, i);
    let seg2 = b.slice(s2, j);
    if (seg2 === "") return numeric ? 1 : -1;
    if (numeric) {
      seg1 = seg1.replace(/^0+/, "");
      seg2 = seg2.replace(/^0+/, "");
      if (seg1.length !== seg2.length) return seg1.length > seg2.length ? 1 : -1;
    }
    if (seg1 !== seg2) return seg1 < seg2 ? -1 : 1;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}

/** RPM [epoch:]version-release comparison. */
export function compareRpm(a: string, b: string): number {
  const [ea, ra] = splitEpoch(a);
  const [eb, rb] = splitEpoch(b);
  if (ea !== eb) return ea - eb;
  const ia = ra.lastIndexOf("-");
  const ib = rb.lastIndexOf("-");
  const c = rpmvercmp(ia >= 0 ? ra.slice(0, ia) : ra, ib >= 0 ? rb.slice(0, ib) : rb);
  if (c !== 0) return c;
  if (ia < 0 || ib < 0) return 0;
  return rpmvercmp(ra.slice(ia + 1), rb.slice(ib + 1));
}

const APK_SUFFIX: Record<string, number> = { alpha: -4, beta: -3, pre: -2, rc: -1, cvs: 1, svn: 2, git: 3, hg: 4, p: 5 };

function parseApk(v: string) {
  const m = /^(.*?)(?:-r(\d+))?$/.exec(v)!;
  const [main = "", ...suffixes] = m[1]!.split("_");
  const lm = /^([\d.]*)([a-z]?)$/.exec(main);
  return {
    nums: (lm?.[1] ?? main).split(".").filter(Boolean).map(Number),
    letter: lm?.[2] ?? "",
    suffixes: suffixes.map((s) => {
      const sm = /^([a-z]+)(\d*)$/.exec(s);
      return [APK_SUFFIX[sm?.[1] ?? ""] ?? 0, Number(sm?.[2] || 0)] as const;
    }),
    rev: Number(m[2] ?? 0),
  };
}

/** Alpine version comparison (close enough to apk's for picking a fix). */
export function compareApk(a: string, b: string): number {
  const pa = parseApk(a);
  const pb = parseApk(b);
  for (let k = 0; k < Math.max(pa.nums.length, pb.nums.length); k++) {
    const x = pa.nums[k];
    const y = pb.nums[k];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x !== y) return x - y;
  }
  if (pa.letter !== pb.letter) return pa.letter < pb.letter ? -1 : 1;
  for (let k = 0; k < Math.max(pa.suffixes.length, pb.suffixes.length); k++) {
    const [sx, nx] = pa.suffixes[k] ?? [0, 0];
    const [sy, ny] = pb.suffixes[k] ?? [0, 0];
    if (sx !== sy) return sx - sy;
    if (nx !== ny) return nx - ny;
  }
  return pa.rev - pb.rev;
}

export function compareVersions(kind: PackageKind, a: string, b: string): number {
  return kind === "deb" ? compareDeb(a, b) : kind === "rpm" ? compareRpm(a, b) : compareApk(a, b);
}

/**
 * The fixed version that applies to an installed version: the lowest fix
 * above it. Null when OSV lists none (no fix released yet).
 */
export function pickFixedVersion(kind: PackageKind, installed: string, fixed: readonly string[]): string | null {
  let best: string | null = null;
  for (const f of fixed) {
    if (compareVersions(kind, f, installed) <= 0) continue;
    if (best === null || compareVersions(kind, f, best) < 0) best = f;
  }
  return best;
}

// ── findings ────────────────────────────────────────────────────────────────

/** One queried package with the advisory ids OSV returned for it. */
export interface ScannedPackage {
  name: string;
  version: string;
  binaries: string[];
  vulnIds: string[];
}

export interface AdvisoryLite {
  id: string;
  cves: string[];
  affected: CompactAffected[];
}

export interface ComputedFinding {
  advisoryId: string;
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  binaries: string[];
}

/** Distro notices that bundle CVEs also published as per-CVE records. */
const NOTICE = /^(USN|DSA|DLA)-/;

/**
 * Findings for one scan. A notice (USN, DSA, DLA) is dropped for a package
 * when per-CVE records for that same package already cover all of its CVEs,
 * so one flaw is not counted twice.
 */
export function computeFindings(
  ecosystem: string,
  kind: PackageKind,
  packages: readonly ScannedPackage[],
  advisories: ReadonlyMap<string, AdvisoryLite>,
): ComputedFinding[] {
  const out: ComputedFinding[] = [];
  for (const p of packages) {
    const ids = [...new Set(p.vulnIds)];
    const covered = new Set<string>();
    for (const id of ids) {
      if (NOTICE.test(id)) continue;
      for (const c of advisories.get(id)?.cves ?? []) covered.add(c);
    }
    for (const id of ids) {
      const adv = advisories.get(id);
      if (NOTICE.test(id) && adv && adv.cves.length > 0 && adv.cves.every((c) => covered.has(c))) continue;
      const fixed = (adv?.affected ?? []).filter((a) => a.e === ecosystem && a.n === p.name).flatMap((a) => a.f);
      out.push({
        advisoryId: id,
        packageName: p.name,
        installedVersion: p.version,
        fixedVersion: pickFixedVersion(kind, p.version, fixed),
        binaries: p.binaries,
      });
    }
  }
  return out;
}

export interface StoredFinding {
  id: string;
  advisoryId: string;
  packageName: string;
}

export interface FindingDiff {
  /** Not open before: new, or reappearing after being resolved. */
  created: ComputedFinding[];
  /** Still present: refresh versions and lastSeenAt. */
  kept: { id: string; finding: ComputedFinding }[];
  /** Open before and gone now: the package was upgraded or removed. */
  resolved: string[];
}

export const findingKey = (f: { advisoryId: string; packageName: string }) => `${f.advisoryId}\u0000${f.packageName}`;

/**
 * Compares a scan with the device's open findings. On a partial scan (the
 * agent cut the package list) a finding is only resolved if its package was
 * in the list: an absent package proves nothing.
 */
export function diffFindings(
  open: readonly StoredFinding[],
  computed: readonly ComputedFinding[],
  opts: { partial: boolean; scannedPackages: ReadonlySet<string> },
): FindingDiff {
  const openByKey = new Map(open.map((f) => [findingKey(f), f]));
  const seen = new Set<string>();
  const diff: FindingDiff = { created: [], kept: [], resolved: [] };
  for (const f of computed) {
    const key = findingKey(f);
    if (seen.has(key)) continue;
    seen.add(key);
    const existing = openByKey.get(key);
    if (existing) diff.kept.push({ id: existing.id, finding: f });
    else diff.created.push(f);
  }
  for (const f of open) {
    if (seen.has(findingKey(f))) continue;
    if (opts.partial && !opts.scannedPackages.has(f.packageName)) continue;
    diff.resolved.push(f.id);
  }
  return diff;
}

// ── risk acceptance ─────────────────────────────────────────────────────────

export interface IgnoreRule {
  id: string;
  advisoryId: string;
  /** Null: team-wide. Otherwise the device row id. */
  deviceId: string | null;
  expiresAt: Date | null;
}

export function isIgnoreActive(rule: Pick<IgnoreRule, "expiresAt">, now: Date): boolean {
  return rule.expiresAt === null || rule.expiresAt.getTime() > now.getTime();
}

/** The ignore that applies to an advisory on a device, if any is in force. */
export function activeIgnore<R extends IgnoreRule>(
  rules: readonly R[],
  advisoryId: string,
  deviceId: string,
  now: Date,
): R | null {
  let teamWide: R | null = null;
  for (const r of rules) {
    if (r.advisoryId !== advisoryId || !isIgnoreActive(r, now)) continue;
    if (r.deviceId === deviceId) return r;
    if (r.deviceId === null) teamWide ??= r;
  }
  return teamWide;
}

// ── alerts ──────────────────────────────────────────────────────────────────

export interface AlertCandidate {
  advisoryId: string;
  cves: string[];
  packageName: string;
  severity: VulnSeverity;
}

const RANK: Record<VulnSeverity, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };

/** New findings at or above a rule's threshold (1 low … 4 critical). */
export function atOrAbove<T extends { severity: VulnSeverity }>(findings: readonly T[], threshold: number): T[] {
  return findings.filter((f) => RANK[f.severity] >= threshold);
}

/** One sentence per device and scan, naming the worst few. */
export function vulnAlertDetail(deviceName: string, findings: readonly AlertCandidate[], max = 5): string {
  const sorted = [...findings].sort(
    (a, b) => RANK[b.severity] - RANK[a.severity] || a.advisoryId.localeCompare(b.advisoryId),
  );
  const counts = new Map<VulnSeverity, number>();
  for (const f of sorted) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  const breakdown = [...counts].map(([s, n]) => `${n} ${s.toLowerCase()}`).join(", ");
  const named = sorted
    .slice(0, max)
    .map((f) => `${f.cves[0] ?? f.advisoryId} in ${f.packageName}`)
    .join(", ");
  const more = sorted.length > max ? ` and ${sorted.length - max} more` : "";
  const n = sorted.length;
  return `${deviceName}: ${n} new vulnerabilit${n === 1 ? "y" : "ies"} (${breakdown}): ${named}${more}`;
}
