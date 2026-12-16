/**
 * Compliance evaluation: a pure function of a rule and a device's inventory.
 *
 * No I/O and no value imports, so it runs under plain Node for its tests
 * (evaluate.test.mjs) and the server persists whatever it returns.
 *
 * The inventory is best-effort, so absence of evidence is not evidence of
 * absence: whenever a pass or fail would rest on a section the agent could not
 * read, or cut to fit the message size limit, the answer is UNKNOWN instead.
 */
import type { ComplianceStatusName, RuleConfig } from "@/lib/compliance";
import type { Fail2banFacts, FirewallFacts } from "@/lib/protocol";

export interface FactsSnapshot {
  packageManager: string | null;
  packagesTotal: number;
  packages: { name: string; version: string }[];
  updates: { name: string; current?: string; available?: string; security?: boolean }[];
  services: { name: string; active: string; sub: string }[];
  listeners: { proto: string; address: string; port: number; process?: string }[];
  /** Sections the agent failed to collect, keyed by section name. */
  errors: Record<string, string> | null;
  truncated: boolean;
  collectedAt: Date | null;
  /** Absent (or null) when the agent does not report the section. */
  firewall?: FirewallFacts | null;
  fail2ban?: Fail2banFacts | null;
}

/** The device's agent integrity state (integrity.service.ts). */
export interface IntegritySnapshotLite {
  state: "OK" | "SUSPECTED";
  reasons: string[];
  binaryVerdict: string;
}

export interface Evaluation {
  status: ComplianceStatusName;
  /** Why it passed or failed, or why it could not be decided. */
  detail: string;
}

type Section = "packages" | "services" | "updates" | "listeners";

/**
 * The agent's Fit() halves sections in this order until the message fits,
 * emptying each before touching the next (agent/internal/facts/facts.go). So a
 * section can only have lost entries if every section before it is now empty.
 */
const TRIM_ORDER: Section[] = ["packages", "services", "updates", "listeners"];

function mayBeTruncated(facts: FactsSnapshot, section: Section): boolean {
  if (section === "packages" && facts.packages.length < facts.packagesTotal) {
    return true;
  }
  if (!facts.truncated) return false;
  for (const earlier of TRIM_ORDER) {
    if (earlier === section) return true;
    if (facts[earlier].length > 0) return false;
  }
  return false;
}

/** Returns an UNKNOWN result if the section is unusable for this question. */
function sectionProblem(
  facts: FactsSnapshot,
  section: Section,
  checkTruncation: boolean,
): Evaluation | null {
  const error = facts.errors?.[section];
  if (error) {
    return { status: "UNKNOWN", detail: `The agent could not read ${section}: ${error}` };
  }
  if (checkTruncation && mayBeTruncated(facts, section)) {
    return {
      status: "UNKNOWN",
      detail: `The ${section} list was shortened to fit the message size limit`,
    };
  }
  return null;
}

const pass = (detail: string): Evaluation => ({ status: "PASS", detail });
const fail = (detail: string): Evaluation => ({ status: "FAIL", detail });

function list(items: string[], max = 5): string {
  if (items.length <= max) return items.join(", ");
  return `${items.slice(0, max).join(", ")} and ${items.length - max} more`;
}

function age(ms: number): string {
  const hours = ms / 3_600_000;
  if (hours < 1) return `${Math.max(1, Math.round(ms / 60_000))} min`;
  if (hours < 48) return `${Math.round(hours)}h`;
  return `${Math.round(hours / 24)} days`;
}

export function evaluate(
  rule: RuleConfig,
  facts: FactsSnapshot | null,
  now: Date = new Date(),
  integrity?: IntegritySnapshotLite | null,
): Evaluation {
  // Integrity is reported on connect, independently of the inventory.
  if (rule.type === "agent_integrity") return evaluateIntegrity(integrity ?? null);

  if (rule.type === "facts_fresh") {
    if (!facts?.collectedAt) return fail("No inventory has been collected");
    const elapsed = now.getTime() - facts.collectedAt.getTime();
    const limit = rule.maxAgeHours * 3_600_000;
    return elapsed > limit
      ? fail(`Last collected ${age(elapsed)} ago (limit ${rule.maxAgeHours}h)`)
      : pass(`Collected ${age(Math.max(elapsed, 0))} ago`);
  }

  if (!facts?.collectedAt) {
    return { status: "UNKNOWN", detail: "No inventory has been collected yet" };
  }

  switch (rule.type) {
    case "port_closed":
      return evaluatePort(rule, facts);
    case "service":
      return evaluateService(rule, facts);
    case "package":
      return evaluatePackage(rule, facts);
    case "no_security_updates":
      return evaluateSecurityUpdates(facts);
    case "firewall_enabled":
    case "firewall_default_incoming":
    case "firewall_port_restricted":
      return evaluateFirewall(rule, facts);
    case "fail2ban_running":
    case "fail2ban_jail_active":
      return evaluateFail2ban(rule, facts);
  }
}

// ── Agent integrity ──────────────────────────────────────────────────────────

function evaluateIntegrity(integrity: IntegritySnapshotLite | null): Evaluation {
  if (!integrity) {
    return {
      status: "UNKNOWN",
      detail: "The agent has not reported its integrity (it may predate the feature; update it)",
    };
  }
  if (integrity.state === "SUSPECTED") {
    return fail(integrity.reasons.length ? list(integrity.reasons, 3) : "Tamper suspected");
  }
  return pass(
    integrity.binaryVerdict === "release"
      ? "Matches its baseline; the binary is a signed release"
      : "Matches its baseline",
  );
}

// ── Firewall ─────────────────────────────────────────────────────────────────

type FirewallRuleConfig = Extract<
  RuleConfig,
  { type: "firewall_enabled" | "firewall_default_incoming" | "firewall_port_restricted" }
>;

function evaluateFirewall(rule: FirewallRuleConfig, facts: FactsSnapshot): Evaluation {
  const fw = facts.firewall;
  if (!fw) {
    return { status: "UNKNOWN", detail: "The agent does not report firewall state (update the agent)" };
  }
  const other = fw.other_firewall;
  const active = fw.ufw_installed && fw.status === "active";

  if (rule.type === "firewall_enabled") {
    if (active) return pass("ufw is active");
    if (other) return pass(`Managed by ${other}${fw.other_detail ? ` (${fw.other_detail})` : ""}`);
    if (fw.ufw_installed && fw.status === "unknown") {
      return { status: "UNKNOWN", detail: `ufw status could not be read${fw.error ? `: ${fw.error}` : ""}` };
    }
    return fail(fw.ufw_installed ? "ufw is installed but inactive" : "No host firewall: ufw is not installed");
  }

  // The remaining checks read ufw's configuration.
  if (!active) {
    if (other) return { status: "UNKNOWN", detail: `Managed by ${other}, which Zenstier does not read` };
    if (fw.ufw_installed && fw.status === "unknown") {
      return { status: "UNKNOWN", detail: "ufw status could not be read" };
    }
    return fail(fw.ufw_installed ? "ufw is inactive, so nothing is filtered" : "No host firewall: ufw is not installed");
  }

  if (rule.type === "firewall_default_incoming") {
    const policy = fw.default_incoming;
    if (!policy) return { status: "UNKNOWN", detail: "The default incoming policy could not be read" };
    const ok = rule.expect === "reject" ? policy === "reject" : policy === "deny" || policy === "reject";
    return ok ? pass(`Default incoming policy is ${policy}`) : fail(`Default incoming policy is ${policy}`);
  }

  return evaluatePortRestricted(rule, fw);
}

function evaluatePortRestricted(
  rule: Extract<RuleConfig, { type: "firewall_port_restricted" }>,
  fw: FirewallFacts,
): Evaluation {
  const label = `${rule.proto === "any" ? "tcp/udp" : rule.proto} ${rule.port}`;
  if (fw.default_incoming === "allow") {
    return fail(`Default incoming policy is allow, so ${label} is open to anyone`);
  }
  const allowed = rule.allowedSources.map(parseCidr);
  if (allowed.some((a) => a === null)) {
    return { status: "UNKNOWN", detail: "An allowed source in this rule is not a valid address" };
  }

  const offending: string[] = [];
  const unclear: string[] = [];
  for (const r of fw.rules) {
    if ((r.action !== "allow" && r.action !== "limit") || r.direction !== "in") continue;
    // Protocol overlap: an "any" rule covers both; "any" in the check means either.
    if (rule.proto !== "any" && r.proto !== "any" && r.proto !== rule.proto) continue;
    if (r.proto !== "any" && r.proto !== "tcp" && r.proto !== "udp") continue;
    if (!portCovers(r.port ?? "", rule.port)) continue;
    const where = `#${r.number} ${r.action} ${r.port ? r.port : "all ports"}${r.app ? ` (${r.app})` : ""} from ${r.from}${r.v6 ? " (v6)" : ""}`;
    if (r.from === "any") {
      offending.push(where);
      continue;
    }
    const source = parseCidr(r.from);
    if (!source) {
      unclear.push(where);
      continue;
    }
    const ok = allowed.some((a) => a !== null && cidrContains(a, source));
    if (!ok) offending.push(where);
  }
  if (offending.length > 0) {
    return fail(`${label} is allowed by ${list(offending, 3)}`);
  }
  if (unclear.length > 0) {
    return { status: "UNKNOWN", detail: `Cannot read the source of ${list(unclear, 3)}` };
  }
  if (fw.rules_truncated) {
    return { status: "UNKNOWN", detail: "The rule list was shortened, so a rule may be missing" };
  }
  return pass(
    rule.allowedSources.length
      ? `${label} is allowed only from listed sources`
      : `No rule allows ${label} in`,
  );
}

/** ufw port specs: "" (any), "22", "8000:8100", "80,443". */
function portCovers(spec: string, port: number): boolean {
  if (spec === "" || spec === "any") return true;
  return spec.split(",").some((item) => {
    const [lo, hi] = item.split(":").map((n) => Number(n));
    if (!Number.isInteger(lo)) return false;
    return hi === undefined ? port === lo : port >= lo! && port <= hi;
  });
}

// Compact address parsing, kept here so this module has no value imports
// (src/lib/firewall.ts has the strict version used to build changes).

interface Cidr {
  bytes: number[];
  prefix: number;
}

function parseV4(s: string): number[] | null {
  const parts = s.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
  return parts.map(Number);
}

function parseV6(s: string): number[] | null {
  let text = s.toLowerCase();
  let tail: number[] = [];
  const last = text.lastIndexOf(":");
  if (text.slice(last + 1).includes(".")) {
    const v4 = parseV4(text.slice(last + 1));
    if (!v4) return null;
    tail = v4;
    text = `${text.slice(0, last + 1)}0:0`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (fill < 0 || (halves.length === 2 && fill < 1)) return null;
  const groups = [...left, ...Array<string>(fill).fill("0"), ...right];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  const bytes = groups.flatMap((g) => {
    const n = parseInt(g, 16);
    return [n >> 8, n & 0xff];
  });
  if (tail.length) bytes.splice(12, 4, ...tail);
  return bytes;
}

function parseCidr(text: string): Cidr | null {
  const [host, prefixText, extra] = text.split("/");
  if (extra !== undefined || !host) return null;
  const bytes = parseV4(host) ?? parseV6(host);
  if (!bytes) return null;
  const max = bytes.length * 8;
  const prefix = prefixText === undefined ? max : Number(prefixText);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
  return { bytes, prefix };
}

function cidrContains(outer: Cidr, inner: Cidr): boolean {
  if (outer.bytes.length !== inner.bytes.length || inner.prefix < outer.prefix) return false;
  let bits = outer.prefix;
  for (let i = 0; bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 0xff : (0xff << (8 - bits)) & 0xff;
    if ((outer.bytes[i]! & mask) !== (inner.bytes[i]! & mask)) return false;
  }
  return true;
}

// ── fail2ban ─────────────────────────────────────────────────────────────────

function evaluateFail2ban(
  rule: Extract<RuleConfig, { type: "fail2ban_running" | "fail2ban_jail_active" }>,
  facts: FactsSnapshot,
): Evaluation {
  const f2b = facts.fail2ban;
  if (!f2b) {
    return { status: "UNKNOWN", detail: "The agent does not report fail2ban state (update the agent)" };
  }
  if (!f2b.installed) return fail("fail2ban is not installed");
  if (!f2b.running) return fail("fail2ban is installed but not running");
  if (rule.type === "fail2ban_running") {
    const n = f2b.jails.length;
    return pass(`fail2ban${f2b.version ? ` ${f2b.version}` : ""} is running with ${n} jail${n === 1 ? "" : "s"}`);
  }
  const jail = f2b.jails.find((j) => j.name === rule.jail);
  if (jail) {
    return pass(`${rule.jail} is active (${jail.currently_banned} banned now, ${jail.total_banned} in total)`);
  }
  if (f2b.error && f2b.jails.length === 0) {
    return { status: "UNKNOWN", detail: `fail2ban jails could not be read: ${f2b.error}` };
  }
  return fail(
    f2b.jails.length
      ? `${rule.jail} is not running (active: ${list(f2b.jails.map((j) => j.name))})`
      : `${rule.jail} is not running (no jails are active)`,
  );
}

// ── Ports ────────────────────────────────────────────────────────────────────

export function isLoopback(address: string): boolean {
  const a = address.toLowerCase();
  if (a === "::1" || a === "localhost") return true;
  const v4 = a.startsWith("::ffff:") ? a.slice(7) : a;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(v4);
}

function evaluatePort(
  rule: Extract<RuleConfig, { type: "port_closed" }>,
  facts: FactsSnapshot,
): Evaluation {
  const protoLabel = rule.proto === "any" ? "tcp/udp" : rule.proto;
  const hits = facts.listeners.filter(
    (l) =>
      l.port === rule.port &&
      // ss may report "tcp6"/"udp6" on some versions.
      (rule.proto === "any" || l.proto.toLowerCase().startsWith(rule.proto)) &&
      !(rule.publicOnly && isLoopback(l.address)),
  );
  if (hits.length > 0) {
    const where = hits.map(
      (l) => `${l.proto} ${l.address.includes(":") ? `[${l.address}]` : l.address}:${l.port}${l.process ? ` (${l.process})` : ""}`,
    );
    return fail(`Listening: ${list(where)}`);
  }
  // A pass here rests on absence, so it needs the complete list.
  const problem = sectionProblem(facts, "listeners", true);
  if (problem) return problem;
  return pass(
    `Nothing listens on ${protoLabel} ${rule.port}${rule.publicOnly ? " outside loopback" : ""}`,
  );
}

// ── Services ─────────────────────────────────────────────────────────────────

/** States in which systemd counts a unit as up or coming up. */
const RUNNING_STATES = new Set(["active", "activating", "reloading"]);

function evaluateService(
  rule: Extract<RuleConfig, { type: "service" }>,
  facts: FactsSnapshot,
): Evaluation {
  const errorOnly = sectionProblem(facts, "services", false);
  if (errorOnly) return errorOnly;

  const unit = facts.services.find((s) => s.name === rule.service);
  if (unit) {
    const state = `${unit.active} (${unit.sub})`;
    if (rule.expect === "active") {
      return unit.active === "active"
        ? pass(`${rule.service} is ${state}`)
        : fail(`${rule.service} is ${state}`);
    }
    return RUNNING_STATES.has(unit.active)
      ? fail(`${rule.service} is ${state}`)
      : pass(`${rule.service} is ${state}`);
  }

  const truncated = sectionProblem(facts, "services", true);
  if (truncated) return truncated;
  return rule.expect === "active"
    ? fail(`${rule.service} is not loaded on this host`)
    : pass(`${rule.service} is not loaded on this host`);
}

// ── Packages ─────────────────────────────────────────────────────────────────

function evaluatePackage(
  rule: Extract<RuleConfig, { type: "package" }>,
  facts: FactsSnapshot,
): Evaluation {
  const errorOnly = sectionProblem(facts, "packages", false);
  if (errorOnly) return errorOnly;

  // rpm can hold several versions of one name (kernels).
  const versions = facts.packages
    .filter((p) => p.name === rule.package)
    .map((p) => p.version);

  if (versions.length === 0) {
    const truncated = sectionProblem(facts, "packages", true);
    if (truncated) return truncated;
    return rule.expect === "absent"
      ? pass(`${rule.package} is not installed`)
      : fail(`${rule.package} is not installed`);
  }

  const installed = list(versions, 3);
  if (rule.expect === "absent") {
    return fail(`${rule.package} ${installed} is installed`);
  }
  if (!rule.minVersion) return pass(`${rule.package} ${installed} is installed`);

  const compare = versionComparator(facts.packageManager);
  if (!compare) {
    return {
      status: "UNKNOWN",
      detail: `Cannot compare ${facts.packageManager ?? "unknown"} versions; ${rule.package} ${installed} is installed`,
    };
  }
  // Any installed version at or above the minimum satisfies the rule.
  return versions.some((v) => compare(v, rule.minVersion!) >= 0)
    ? pass(`${rule.package} ${installed} is installed (needs ≥ ${rule.minVersion})`)
    : fail(`${rule.package} ${installed} is older than ${rule.minVersion}`);
}

// ── Security updates ─────────────────────────────────────────────────────────

/** Package managers whose update listing says which updates are security fixes. */
const CLASSIFIES_SECURITY = new Set(["dpkg", "rpm"]);

function evaluateSecurityUpdates(facts: FactsSnapshot): Evaluation {
  const errorOnly = sectionProblem(facts, "updates", false);
  if (errorOnly) return errorOnly;
  if (!facts.packageManager || !CLASSIFIES_SECURITY.has(facts.packageManager)) {
    return {
      status: "UNKNOWN",
      detail: `${facts.packageManager ?? "This host's package manager"} does not mark which updates are security fixes`,
    };
  }

  const security = facts.updates.filter((u) => u.security).map((u) => u.name);
  if (security.length > 0) {
    return fail(
      `${security.length} security update${security.length === 1 ? "" : "s"} pending: ${list(security)}`,
    );
  }
  // The agent sorts security updates first and trims from the end, so if any
  // update survived trimming, no security update was dropped. Only an empty,
  // trimmed list leaves the question open.
  if (facts.updates.length === 0 && mayBeTruncated(facts, "updates")) {
    return {
      status: "UNKNOWN",
      detail: "The updates list was shortened to fit the message size limit",
    };
  }
  return pass(
    facts.updates.length
      ? `No security updates pending (${facts.updates.length} other update${facts.updates.length === 1 ? "" : "s"})`
      : "No updates pending",
  );
}

// ── Version comparison ───────────────────────────────────────────────────────

export function versionComparator(
  packageManager: string | null,
): ((a: string, b: string) => number) | null {
  if (packageManager === "dpkg") return compareDebian;
  if (packageManager === "rpm") return compareRpm;
  return null;
}

function splitEpoch(v: string): [number, string] {
  const m = /^(\d+):(.*)$/.exec(v);
  return m ? [parseInt(m[1]!, 10), m[2]!] : [0, v];
}

const isDigit = (c: string) => c >= "0" && c <= "9";
const isAlpha = (c: string) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");

/** dpkg's character weight: "~" sorts before everything, even the end. */
function debOrder(c: string): number {
  if (c === "") return 0;
  if (isDigit(c)) return 0;
  if (isAlpha(c)) return c.charCodeAt(0);
  if (c === "~") return -1;
  return c.charCodeAt(0) + 256;
}

/** dpkg's verrevcmp(). */
function debVerrevcmp(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    let firstDiff = 0;
    while ((i < a.length && !isDigit(a[i]!)) || (j < b.length && !isDigit(b[j]!))) {
      const ac = debOrder(a[i] ?? "");
      const bc = debOrder(b[j] ?? "");
      if (ac !== bc) return ac - bc;
      i++;
      j++;
    }
    while (a[i] === "0") i++;
    while (b[j] === "0") j++;
    while (i < a.length && j < b.length && isDigit(a[i]!) && isDigit(b[j]!)) {
      if (!firstDiff) firstDiff = a.charCodeAt(i) - b.charCodeAt(j);
      i++;
      j++;
    }
    if (i < a.length && isDigit(a[i]!)) return 1;
    if (j < b.length && isDigit(b[j]!)) return -1;
    if (firstDiff) return firstDiff;
  }
  return 0;
}

/** Debian policy ordering: epoch, then upstream version, then revision. */
export function compareDebian(a: string, b: string): number {
  const [ea, ra] = splitEpoch(a.trim());
  const [eb, rb] = splitEpoch(b.trim());
  if (ea !== eb) return Math.sign(ea - eb);
  const da = ra.lastIndexOf("-");
  const db = rb.lastIndexOf("-");
  const upA = da >= 0 ? ra.slice(0, da) : ra;
  const upB = db >= 0 ? rb.slice(0, db) : rb;
  const revA = da >= 0 ? ra.slice(da + 1) : "";
  const revB = db >= 0 ? rb.slice(db + 1) : "";
  return Math.sign(debVerrevcmp(upA, upB) || debVerrevcmp(revA, revB));
}

/** rpm's rpmvercmp() for one version or release string. */
function rpmvercmp(a: string, b: string): number {
  if (a === b) return 0;
  const isAlnum = (c: string) => isDigit(c) || isAlpha(c);
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    while (i < a.length && !isAlnum(a[i]!) && a[i] !== "~" && a[i] !== "^") i++;
    while (j < b.length && !isAlnum(b[j]!) && b[j] !== "~" && b[j] !== "^") j++;

    // "~" sorts before everything, including the end of the string.
    if (a[i] === "~" || b[j] === "~") {
      if (a[i] !== "~") return 1;
      if (b[j] !== "~") return -1;
      i++;
      j++;
      continue;
    }
    // "^" sorts after the end of the string but before anything else.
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

    const numeric = isDigit(a[i]!);
    const take = numeric ? isDigit : isAlpha;
    let ei = i;
    let ej = j;
    while (ei < a.length && take(a[ei]!)) ei++;
    while (ej < b.length && take(b[ej]!)) ej++;
    // Segments of different kinds: a number is newer than letters.
    if (ej === j) return numeric ? 1 : -1;

    let sa = a.slice(i, ei);
    let sb = b.slice(j, ej);
    if (numeric) {
      sa = sa.replace(/^0+/, "");
      sb = sb.replace(/^0+/, "");
      if (sa.length !== sb.length) return sa.length > sb.length ? 1 : -1;
    }
    if (sa !== sb) return sa < sb ? -1 : 1;
    i = ei;
    j = ej;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}

/**
 * Compares rpm "[epoch:]version-release" strings. The agent reports
 * "%{VERSION}-%{RELEASE}"; a minimum without a release compares the version
 * alone, as rpm does for a dependency like "openssl >= 3.0.7".
 */
export function compareRpm(a: string, b: string): number {
  const [ea, ra] = splitEpoch(a.trim());
  const [eb, rb] = splitEpoch(b.trim());
  if (ea !== eb) return Math.sign(ea - eb);
  const da = ra.lastIndexOf("-");
  const db = rb.lastIndexOf("-");
  const verA = da >= 0 ? ra.slice(0, da) : ra;
  const verB = db >= 0 ? rb.slice(0, db) : rb;
  const byVersion = rpmvercmp(verA, verB);
  if (byVersion !== 0 || da < 0 || db < 0) return byVersion;
  return rpmvercmp(ra.slice(da + 1), rb.slice(db + 1));
}
