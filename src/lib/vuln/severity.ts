/**
 * Severity of an OSV advisory, and the compact form the server caches.
 *
 * Pure and import-free (tests in severity.test.mjs).
 *
 * Rule: the distribution's own rating wins when it gives one (Ubuntu priority,
 * Debian urgency, the Red Hat style "Important:" prefix of AlmaLinux/Rocky
 * advisories, database_specific.severity), because it reflects how the package
 * is built and shipped there. Otherwise the highest CVSS v3.x/v2 base score
 * computed from the vectors decides. CVSS v4 vectors are not scored; with
 * nothing else to go on the advisory is UNKNOWN.
 */

export const VULN_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const;
export type VulnSeverity = (typeof VULN_SEVERITIES)[number];

/** Rank for thresholds: alert rules store 1 (low) to 4 (critical). */
export const SEVERITY_RANK: Record<VulnSeverity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  UNKNOWN: 0,
};

/** Severities at or above a rank, for queries. */
export function severitiesAtLeast(rank: number): VulnSeverity[] {
  return VULN_SEVERITIES.filter((s) => SEVERITY_RANK[s] >= rank);
}

export function severityFromScore(score: number): VulnSeverity {
  if (!Number.isFinite(score)) return "UNKNOWN";
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MEDIUM";
  return "LOW";
}

/** A distribution's word for severity, or null if it says nothing usable. */
export function severityFromPriority(word: unknown): VulnSeverity | null {
  if (typeof word !== "string") return null;
  // Debian marks unconfirmed ratings with trailing asterisks ("low**").
  switch (word.trim().toLowerCase().replace(/\*+$/, "")) {
    case "critical":
      return "CRITICAL";
    case "high":
    case "important":
      return "HIGH";
    case "medium":
    case "moderate":
      return "MEDIUM";
    case "low":
    case "negligible":
    case "unimportant":
      return "LOW";
    default:
      // "not yet assigned", "untriaged", "end-of-life", ...
      return null;
  }
}

// ── CVSS ────────────────────────────────────────────────────────────────────

function parseVector(vector: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of vector.split("/")) {
    const [k, v] = part.split(":");
    if (k && v) out[k] = v;
  }
  return out;
}

/** CVSS v3.0/v3.1 "Roundup": smallest one-decimal number >= x. */
function roundUp(x: number): number {
  const i = Math.round(x * 100_000);
  return i % 10_000 === 0 ? i / 100_000 : (Math.floor(i / 10_000) + 1) / 10;
}

/** CVSS v3.x base score from a vector, or null if it is not one. */
export function cvss3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m = parseVector(vector);
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV ?? ""];
  const AC = { L: 0.77, H: 0.44 }[m.AC ?? ""];
  const UI = { N: 0.85, R: 0.62 }[m.UI ?? ""];
  const scope = m.S;
  if (scope !== "U" && scope !== "C") return null;
  const PR =
    scope === "C" ? { N: 0.85, L: 0.68, H: 0.5 }[m.PR ?? ""] : { N: 0.85, L: 0.62, H: 0.27 }[m.PR ?? ""];
  const cia = (v: string | undefined) => ({ H: 0.56, L: 0.22, N: 0 })[v ?? ""];
  const C = cia(m.C);
  const I = cia(m.I);
  const A = cia(m.A);
  if ([AV, AC, UI, PR, C, I, A].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - C!) * (1 - I!) * (1 - A!);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * AV! * AC! * PR! * UI!;
  if (impact <= 0) return 0;
  return scope === "U"
    ? roundUp(Math.min(impact + exploitability, 10))
    : roundUp(Math.min(1.08 * (impact + exploitability), 10));
}

/** CVSS v2 base score from a vector ("AV:N/AC:L/Au:N/C:P/I:P/A:P"). */
export function cvss2BaseScore(vector: string): number | null {
  const m = parseVector(vector.replace(/^\(|\)$/g, ""));
  const AV = { L: 0.395, A: 0.646, N: 1.0 }[m.AV ?? ""];
  const AC = { H: 0.35, M: 0.61, L: 0.71 }[m.AC ?? ""];
  const Au = { M: 0.45, S: 0.56, N: 0.704 }[m.Au ?? ""];
  const cia = (v: string | undefined) => ({ N: 0, P: 0.275, C: 0.66 })[v ?? ""];
  const C = cia(m.C);
  const I = cia(m.I);
  const A = cia(m.A);
  if ([AV, AC, Au, C, I, A].some((x) => x === undefined)) return null;
  const impact = 10.41 * (1 - (1 - C!) * (1 - I!) * (1 - A!));
  const exploitability = 20 * AV! * AC! * Au!;
  const f = impact === 0 ? 0 : 1.176;
  return Math.round((0.6 * impact + 0.4 * exploitability - 1.5) * f * 10) / 10;
}

/** A score from one OSV `severity[]` entry, or null. */
export function scoreOf(entry: { type?: unknown; score?: unknown }): number | null {
  if (typeof entry?.score !== "string") return null;
  const s = entry.score.trim();
  if (/^\d+(\.\d+)?$/.test(s)) {
    const n = Number(s);
    return n >= 0 && n <= 10 ? n : null;
  }
  if (entry.type === "CVSS_V3" || s.startsWith("CVSS:3.")) return cvss3BaseScore(s);
  if (entry.type === "CVSS_V2") return cvss2BaseScore(s);
  return null;
}

// ── OSV records ─────────────────────────────────────────────────────────────

/** The parts of an OSV vulnerability record this module reads. */
export interface OsvRecord {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[] | null;
  upstream?: string[] | null;
  related?: string[] | null;
  published?: string;
  modified?: string;
  severity?: { type?: string; score?: string }[] | null;
  database_specific?: Record<string, unknown> | null;
  affected?: {
    package?: { ecosystem?: string; name?: string };
    ranges?: { type?: string; events?: Record<string, string>[] }[];
    severity?: { type?: string; score?: string }[] | null;
    ecosystem_specific?: Record<string, unknown> | null;
    database_specific?: Record<string, unknown> | null;
  }[];
}

/** The fixed versions OSV lists for one (ecosystem, package). */
export interface CompactAffected {
  /** Ecosystem, e.g. "Ubuntu:22.04:LTS". */
  e: string;
  /** Package name. */
  n: string;
  /** "fixed" events across its ranges, in order. */
  f: string[];
}

export interface AdvisorySummary {
  id: string;
  /** CVE ids first, then any other aliases. */
  aliases: string[];
  /** CVE ids the advisory covers (its own id included when it embeds one). */
  cves: string[];
  summary: string;
  severity: VulnSeverity;
  /** Highest CVSS base score computed from the vectors, if any. */
  score: number | null;
  publishedAt: string | null;
  modifiedAt: string | null;
  affected: CompactAffected[];
}

const CVE = /CVE-\d{4}-\d{4,}/;

const RED_HAT_PREFIX = /^(Critical|Important|Moderate|Low):/i;

/** The distribution's own rating, the highest if it gives several. */
function distroSeverity(v: OsvRecord): VulnSeverity | null {
  const words: unknown[] = [];
  for (const s of v.severity ?? []) {
    if (s?.type && !String(s.type).startsWith("CVSS")) words.push(s.score);
  }
  words.push(v.database_specific?.severity);
  for (const a of v.affected ?? []) {
    words.push(a.ecosystem_specific?.urgency, a.ecosystem_specific?.severity, a.database_specific?.severity);
    for (const s of a.severity ?? []) {
      if (s?.type && !String(s.type).startsWith("CVSS")) words.push(s.score);
    }
  }
  const prefix = RED_HAT_PREFIX.exec(v.summary ?? "");
  if (prefix) words.push(prefix[1]);
  let best: VulnSeverity | null = null;
  for (const w of words) {
    const s = severityFromPriority(w);
    if (s && (!best || SEVERITY_RANK[s] > SEVERITY_RANK[best])) best = s;
  }
  return best;
}

function maxScore(v: OsvRecord): number | null {
  let best: number | null = null;
  const entries = [...(v.severity ?? []), ...(v.affected ?? []).flatMap((a) => a.severity ?? [])];
  for (const e of entries) {
    const s = scoreOf(e);
    if (s !== null && (best === null || s > best)) best = s;
  }
  return best;
}

export function deriveSeverity(v: OsvRecord): { severity: VulnSeverity; score: number | null } {
  const score = maxScore(v);
  const distro = distroSeverity(v);
  if (distro) return { severity: distro, score };
  if (score !== null) return { severity: severityFromScore(score), score };
  return { severity: "UNKNOWN", score: null };
}

/** The compact, cacheable view of an OSV record. */
export function summariseAdvisory(v: OsvRecord): AdvisorySummary {
  const cves = new Set<string>();
  const others = new Set<string>();
  const own = CVE.exec(v.id);
  if (own) cves.add(own[0]);
  for (const a of [...(v.aliases ?? []), ...(v.upstream ?? []), ...(v.related ?? [])]) {
    if (typeof a !== "string") continue;
    if (/^CVE-\d{4}-\d{4,}$/.test(a)) cves.add(a);
    else if ((v.aliases ?? []).includes(a)) others.add(a);
  }
  const affected: CompactAffected[] = [];
  for (const a of v.affected ?? []) {
    const e = a.package?.ecosystem;
    const n = a.package?.name;
    if (!e || !n) continue;
    const f: string[] = [];
    for (const r of a.ranges ?? []) {
      for (const ev of r.events ?? []) {
        if (typeof ev.fixed === "string" && !f.includes(ev.fixed)) f.push(ev.fixed);
      }
    }
    affected.push({ e, n, f });
  }
  const { severity, score } = deriveSeverity(v);
  const summary = (v.summary?.trim() || firstSentence(v.details ?? "")).slice(0, 500);
  return {
    id: v.id,
    aliases: [...[...cves].sort(), ...[...others].sort()],
    cves: [...cves].sort(),
    summary,
    severity,
    score,
    publishedAt: v.published ?? null,
    modifiedAt: v.modified ?? null,
    affected,
  };
}

function firstSentence(text: string): string {
  const t = text.replace(/\s+/g, " ").trim();
  const end = t.search(/[.!?](\s|$)/);
  return end > 0 && end < 300 ? t.slice(0, end + 1) : t.slice(0, 300);
}
