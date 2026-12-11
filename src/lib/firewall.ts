import { z } from "zod";

/**
 * Host firewall (ufw) and fail2ban management: operation schemas, value
 * validation and the shell scripts that carry a change to a device.
 *
 * Pure and dependency-free apart from zod, so the server, the forms and the
 * tests (firewall.test.mjs, which runs the scripts in a real shell) share one
 * implementation.
 *
 * Safety model, as for saved scripts: every value is validated against a
 * narrow pattern first, and is then still single-quoted (`shellQuote`) where
 * it appears in the script, so a value can only ever be one argument. Values
 * read back from a device's inventory (a rule to delete, the managed
 * fail2ban file) are untrusted and go through the same schemas.
 */

// ── Paths ────────────────────────────────────────────────────────────────────

export interface FirewallPaths {
  ufwDir: string;
  ufwDefaults: string;
  /** Where changes applied with automatic rollback keep their backups. */
  rollbackDir: string;
  fail2banJailD: string;
}

export const DEFAULT_PATHS: FirewallPaths = {
  ufwDir: "/etc/ufw",
  ufwDefaults: "/etc/default/ufw",
  rollbackDir: "/var/lib/zenstier/firewall/rollback",
  fail2banJailD: "/etc/fail2ban/jail.d",
};

export const MANAGED_FILE_NAME = "zenstier.local";

/** Must match the command limit in dispatchCommandSchema. */
export const MAX_SCRIPT_LENGTH = 8192;

export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

// ── Addresses ────────────────────────────────────────────────────────────────

/** Strict dotted quad: no leading zeros, which some parsers read as octal. */
export function parseIPv4(s: string): number[] | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

/** IPv6 text to 16 bytes. Accepts "::" and a dotted IPv4 tail; no zone ids. */
export function parseIPv6(s: string): number[] | null {
  if (!/^[0-9A-Fa-f:.]{2,45}$/.test(s)) return null;
  let text = s;
  let tail: number[] = [];
  const lastColon = text.lastIndexOf(":");
  if (text.slice(lastColon + 1).includes(".")) {
    const v4 = parseIPv4(text.slice(lastColon + 1));
    if (!v4) return null;
    tail = v4;
    text = text.slice(0, lastColon + 1) + "0:0";
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const group = (g: string) => (/^[0-9A-Fa-f]{1,4}$/.test(g) ? parseInt(g, 16) : -1);
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const groups: number[] = [];
  for (const g of left) groups.push(group(g));
  if (halves.length === 2) {
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    for (let i = 0; i < missing; i++) groups.push(0);
  }
  for (const g of right) groups.push(group(g));
  if (groups.length !== 8 || groups.some((g) => g < 0)) return null;
  const bytes: number[] = [];
  for (const g of groups) bytes.push(g >> 8, g & 0xff);
  if (tail.length) bytes.splice(12, 4, ...tail);
  return bytes;
}

export interface ParsedAddress {
  version: 4 | 6;
  bytes: number[];
  /** Prefix length; 32 or 128 for a single address. */
  prefix: number;
  /** Whether the text had an explicit "/prefix". */
  cidr: boolean;
}

export function parseAddress(text: string): ParsedAddress | null {
  const slash = text.indexOf("/");
  const host = slash >= 0 ? text.slice(0, slash) : text;
  const prefixText = slash >= 0 ? text.slice(slash + 1) : null;
  const v4 = parseIPv4(host);
  const bytes = v4 ?? parseIPv6(host);
  if (!bytes) return null;
  const version = v4 ? 4 : 6;
  const max = version === 4 ? 32 : 128;
  let prefix = max;
  if (prefixText !== null) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(prefixText)) return null;
    prefix = Number(prefixText);
    if (prefix > max) return null;
  }
  return { version, bytes, prefix, cidr: prefixText !== null };
}

/** True when every address in `inner` is also in `outer`. */
export function cidrContains(outer: ParsedAddress, inner: ParsedAddress): boolean {
  if (outer.version !== inner.version || inner.prefix < outer.prefix) return false;
  let bits = outer.prefix;
  for (let i = 0; bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 0xff : (0xff << (8 - bits)) & 0xff;
    if ((outer.bytes[i]! & mask) !== (inner.bytes[i]! & mask)) return false;
  }
  return true;
}

/** "any", 0.0.0.0/0 and ::/0 all mean every source. */
export function isAnyAddress(text: string): boolean {
  if (text === "any") return true;
  const p = parseAddress(text);
  return p !== null && p.prefix === 0;
}

const ADDRESS_MESSAGE = "Enter an IPv4 or IPv6 address, or a CIDR such as 203.0.113.0/24";

/** One IPv4/IPv6 address or CIDR. */
export const addressSchema = z
  .string()
  .trim()
  .min(1, ADDRESS_MESSAGE)
  .max(49)
  .refine((v) => parseAddress(v) !== null, ADDRESS_MESSAGE);

/** One address, no prefix: what fail2ban bans. */
export const hostAddressSchema = z
  .string()
  .trim()
  .min(1, "Enter an IP address")
  .max(45)
  .refine((v) => {
    const p = parseAddress(v);
    return p !== null && !p.cidr;
  }, "Enter a single IPv4 or IPv6 address");

/** "any" or an address/CIDR. */
export const sourceSchema = z.union([z.literal("any"), addressSchema]);

// ── Ports, names, comments ───────────────────────────────────────────────────

const PORT_ITEM = /^([1-9][0-9]{0,4})(?::([1-9][0-9]{0,4}))?$/;

/**
 * "22", "8000:8100" or a comma list of those. ufw counts a range as two of
 * its 15 multiport slots.
 */
export function parsePortSpec(text: string): { ranges: [number, number][]; multi: boolean } | null {
  const items = text.split(",");
  const ranges: [number, number][] = [];
  let slots = 0;
  for (const item of items) {
    const m = PORT_ITEM.exec(item);
    if (!m) return null;
    const lo = Number(m[1]);
    const hi = m[2] ? Number(m[2]) : lo;
    if (lo > 65535 || hi > 65535 || (m[2] && hi <= lo)) return null;
    ranges.push([lo, hi]);
    slots += m[2] ? 2 : 1;
  }
  if (slots > 15) return null;
  return { ranges, multi: items.length > 1 || ranges.some(([lo, hi]) => lo !== hi) };
}

export function portSpecCovers(spec: string, port: number): boolean {
  if (spec === "" || spec === "any") return true;
  const parsed = parsePortSpec(spec);
  return parsed !== null && parsed.ranges.some(([lo, hi]) => port >= lo && port <= hi);
}

export const portSpecSchema = z
  .string()
  .trim()
  .min(1, "Enter a port")
  .max(96)
  .refine(
    (v) => parsePortSpec(v) !== null,
    "Enter a port (22), a range (8000:8100) or a list (80,443), at most 15 ports",
  );

export const portSchema = z.coerce
  .number()
  .int("Enter a port number")
  .min(1, "Ports are 1 to 65535")
  .max(65535, "Ports are 1 to 65535");

/** ufw application profile names, e.g. "OpenSSH" or "Nginx Full". */
export const appNameSchema = z
  .string()
  .trim()
  .min(1, "Enter an application profile")
  .max(64)
  .regex(/^[A-Za-z0-9][A-Za-z0-9 ._+-]*$/, "Not a valid ufw application profile name");

/** Rule comments: shown in `ufw status`, so kept to a plain, short charset. */
export const commentSchema = z
  .string()
  .trim()
  .max(64, "Comments are at most 64 characters")
  .regex(
    /^[A-Za-z0-9 ._,:/()@#+-]*$/,
    "Comments may use letters, digits, spaces and . _ , : / ( ) @ # + -",
  );

export const jailNameSchema = z
  .string()
  .trim()
  .min(1, "Enter a jail")
  .max(64)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/, "Not a valid jail name");

/** Network interface names (Linux IFNAMSIZ is 16 including the NUL). */
const interfaceSchema = z
  .string()
  .max(15)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.@-]*$/, "Not a valid interface name");

export const UFW_ACTIONS = ["allow", "deny", "reject", "limit"] as const;
export type UfwAction = (typeof UFW_ACTIONS)[number];
export const UFW_POLICIES = ["allow", "deny", "reject"] as const;
export const UFW_LOG_LEVELS = ["off", "low", "medium", "high", "full"] as const;
export const PROTOCOLS = ["tcp", "udp", "any"] as const;

export const ROLLBACK_ID_PATTERN = /^[a-f0-9]{16}$/;
const rollbackMinutesSchema = z.coerce.number().int().min(1).max(60);

/** Always kept in the managed ignoreip line, as in fail2ban's own default. */
export const BASELINE_IGNOREIP = ["127.0.0.1/8", "::1"];
export const MAX_IGNOREIP = 50;
export const MAX_MANAGED_JAILS = 30;

const DAY = 86_400;
export const jailSettingsSchema = z.object({
  jail: jailNameSchema,
  enabled: z.boolean(),
  maxretry: z.coerce.number().int().min(1, "Max retries is 1 to 100").max(100, "Max retries is 1 to 100"),
  findtime: z.coerce.number().int().min(60, "Find time is at least 60 seconds").max(30 * DAY, "Find time is at most 30 days"),
  bantime: z.coerce.number().int().min(60, "Ban time is at least 60 seconds").max(365 * DAY, "Ban time is at most a year"),
});
export type JailSettings = z.infer<typeof jailSettingsSchema>;

// ── Rules read back from a device ────────────────────────────────────────────

/**
 * A ufw rule as reported in the inventory, re-validated before it is used to
 * build a `ufw delete`. Mirrors FirewallRule in agent/internal/protocol.
 */
export const ufwRuleSpecSchema = z.object({
  action: z.enum(UFW_ACTIONS),
  direction: z.enum(["in", "out", "fwd"]),
  log: z.enum(["", "log", "log-all"]).default(""),
  proto: z.enum(["tcp", "udp", "any", "ipv6", "esp", "ah", "gre", "igmp"]),
  port: z.union([z.literal(""), portSpecSchema]).default(""),
  from_port: z.union([z.literal(""), portSpecSchema]).default(""),
  app: z.union([z.literal(""), appNameSchema]).default(""),
  from_app: z.union([z.literal(""), appNameSchema]).default(""),
  from: sourceSchema,
  to: sourceSchema,
  interface: z.union([z.literal(""), interfaceSchema]).default(""),
  interface_out: z.union([z.literal(""), interfaceSchema]).default(""),
  v6: z.boolean().default(false),
});
export type UfwRuleSpec = z.infer<typeof ufwRuleSpecSchema>;

// ── Operations ───────────────────────────────────────────────────────────────

const ruleAdd = z
  .object({
    op: z.literal("ufw_rule_add"),
    action: z.enum(UFW_ACTIONS),
    direction: z.enum(["in", "out"]).default("in"),
    /** Empty with no app: the rule covers every port. */
    port: z.union([z.literal(""), portSpecSchema]).default(""),
    proto: z.enum(PROTOCOLS).default("tcp"),
    app: z.union([z.literal(""), appNameSchema]).default(""),
    from: sourceSchema.default("any"),
    to: sourceSchema.default("any"),
    comment: commentSchema.default(""),
    /** Insert before every other rule, so it wins over a broader one. */
    prepend: z.boolean().default(false),
    rollbackMinutes: rollbackMinutesSchema.optional(),
  })
  .superRefine((v, ctx) => {
    if (v.port && v.app) {
      ctx.addIssue({ code: "custom", path: ["app"], message: "Choose a port or an application profile, not both" });
    }
    const spec = v.port ? parsePortSpec(v.port) : null;
    if (spec?.multi && v.proto === "any") {
      ctx.addIssue({ code: "custom", path: ["proto"], message: "Port ranges and lists need tcp or udp" });
    }
    if (v.app && v.proto !== "any" && v.proto !== "tcp") {
      // The profile defines its own protocols.
      ctx.addIssue({ code: "custom", path: ["proto"], message: "Application profiles set their own protocol" });
    }
    const from = v.from !== "any" ? parseAddress(v.from) : null;
    const to = v.to !== "any" ? parseAddress(v.to) : null;
    if (from && to && from.version !== to.version) {
      ctx.addIssue({ code: "custom", path: ["to"], message: "From and to must both be IPv4 or both IPv6" });
    }
    if (v.action === "limit" && v.direction !== "in") {
      ctx.addIssue({ code: "custom", path: ["action"], message: "Rate limiting applies to incoming connections" });
    }
    if (!v.port && !v.app && v.from === "any" && v.to === "any" && v.direction === "in") {
      ctx.addIssue({
        code: "custom",
        path: ["port"],
        message: "A rule for every port from anywhere is the default policy: set a port, an application or a source",
      });
    }
  });

const ruleDelete = z.object({
  op: z.literal("ufw_rule_delete"),
  rule: ufwRuleSpecSchema,
  rollbackMinutes: rollbackMinutesSchema.optional(),
});

const setDefault = z
  .object({
    op: z.literal("ufw_default"),
    direction: z.enum(["incoming", "outgoing", "routed"]),
    policy: z.enum(UFW_POLICIES),
    /** Required to deny outgoing traffic: the agent itself connects out. */
    acknowledgeAgentRisk: z.boolean().default(false),
    rollbackMinutes: rollbackMinutesSchema.optional(),
  })
  .superRefine((v, ctx) => {
    if (v.direction === "outgoing" && v.policy !== "allow") {
      if (!v.acknowledgeAgentRisk) {
        ctx.addIssue({
          code: "custom",
          path: ["acknowledgeAgentRisk"],
          message:
            "Denying outgoing traffic can cut the agent off from Zenstier (MQTT on 8883, DNS, HTTPS). Confirm that allow-out rules cover them",
        });
      }
      if (!v.rollbackMinutes) {
        ctx.addIssue({
          code: "custom",
          path: ["rollbackMinutes"],
          message: "Denying outgoing traffic must be applied with automatic rollback",
        });
      }
    }
  });

const setLogging = z.object({
  op: z.literal("ufw_logging"),
  level: z.enum(UFW_LOG_LEVELS),
});

const enable = z.object({
  op: z.literal("ufw_enable"),
  /** The port sshd listens on; checked for an allow rule before enabling. */
  sshPort: portSchema.default(22),
  /** Adds "allow from <sshFrom> to any port <sshPort> proto tcp" first. */
  sshFrom: z.union([z.literal(""), sourceSchema]).default(""),
  /** Enable even without an SSH allow rule. */
  force: z.boolean().default(false),
  rollbackMinutes: rollbackMinutesSchema.optional(),
});

const simple = <T extends string>(op: T) =>
  z.object({ op: z.literal(op), rollbackMinutes: rollbackMinutesSchema.optional() });

const keep = z.object({
  op: z.literal("ufw_keep"),
  rollbackId: z.string().regex(ROLLBACK_ID_PATTERN, "Not a rollback id"),
});

const install = z.object({
  op: z.literal("install"),
  package: z.enum(["ufw", "fail2ban"]),
});

const ban = z.object({
  op: z.literal("f2b_ban"),
  jail: jailNameSchema,
  ip: hostAddressSchema,
});

const unban = z.object({
  op: z.literal("f2b_unban"),
  /** "" unbans from every jail. */
  jail: z.union([z.literal(""), jailNameSchema]).default(""),
  ip: hostAddressSchema,
});

const ignoreAdd = z.object({ op: z.literal("f2b_ignore_add"), address: addressSchema });
const ignoreRemove = z.object({ op: z.literal("f2b_ignore_remove"), address: addressSchema });
const jailConfig = jailSettingsSchema.extend({ op: z.literal("f2b_jail") });
const service = z.object({
  op: z.literal("f2b_service"),
  action: z.enum(["start", "stop"]),
});

export const firewallOpSchema = z.discriminatedUnion("op", [
  ruleAdd,
  ruleDelete,
  setDefault,
  setLogging,
  enable,
  simple("ufw_disable"),
  simple("ufw_reload"),
  keep,
  install,
  ban,
  unban,
  ignoreAdd,
  ignoreRemove,
  jailConfig,
  service,
]);

export type FirewallOp = z.infer<typeof firewallOpSchema>;
export type FirewallOpName = FirewallOp["op"];

export function isUfwOp(op: FirewallOp): boolean {
  return op.op.startsWith("ufw_");
}

export function isManagedFileOp(op: FirewallOp): boolean {
  return op.op === "f2b_ignore_add" || op.op === "f2b_ignore_remove" || op.op === "f2b_jail";
}

// ── Descriptions ─────────────────────────────────────────────────────────────

function portLabel(port: string, proto: string): string {
  return proto === "any" ? port : `${port}/${proto}`;
}

/** The ufw words for a rule's target, e.g. "22/tcp from 203.0.113.0/24". */
export function describeRuleSpec(r: {
  action: string;
  direction: string;
  port: string;
  proto: string;
  app: string;
  from: string;
  to: string;
  v6?: boolean;
}): string {
  const what = r.app ? r.app : r.port ? portLabel(r.port, r.proto) : r.proto === "any" ? "all traffic" : `all ${r.proto}`;
  const parts = [r.action, r.direction === "fwd" ? "routed" : r.direction, what];
  if (r.from !== "any") parts.push(`from ${r.from}`);
  if (r.to !== "any") parts.push(`to ${r.to}`);
  if (r.v6) parts.push("(v6)");
  return parts.join(" ");
}

/** One line for the audit log, history and approvers. Only validated text. */
export function describeOp(op: FirewallOp): string {
  const rb = "rollbackMinutes" in op && op.rollbackMinutes ? `, rollback in ${op.rollbackMinutes} min` : "";
  switch (op.op) {
    case "ufw_rule_add":
      return `ufw ${describeRuleSpec({ ...op, v6: false })}${op.comment ? ` (${op.comment})` : ""}${rb}`;
    case "ufw_rule_delete":
      return `ufw delete ${describeRuleSpec(op.rule)}${rb}`;
    case "ufw_default":
      return `ufw default ${op.policy} ${op.direction}${rb}`;
    case "ufw_logging":
      return `ufw logging ${op.level}`;
    case "ufw_enable":
      return `ufw enable${op.sshFrom ? ` (allow ssh ${op.sshPort} from ${op.sshFrom})` : ""}${op.force ? " without SSH check" : ""}${rb}`;
    case "ufw_disable":
      return `ufw disable${rb}`;
    case "ufw_reload":
      return `ufw reload${rb}`;
    case "ufw_keep":
      return `ufw keep changes (cancel rollback ${op.rollbackId})`;
    case "install":
      return `install ${op.package}`;
    case "f2b_ban":
      return `fail2ban ban ${op.ip} in ${op.jail}`;
    case "f2b_unban":
      return `fail2ban unban ${op.ip}${op.jail ? ` in ${op.jail}` : " in all jails"}`;
    case "f2b_ignore_add":
      return `fail2ban ignoreip add ${op.address}`;
    case "f2b_ignore_remove":
      return `fail2ban ignoreip remove ${op.address}`;
    case "f2b_jail":
      return `fail2ban jail ${op.jail} ${op.enabled ? "enabled" : "disabled"} maxretry=${op.maxretry} findtime=${op.findtime}s bantime=${op.bantime}s`;
    case "f2b_service":
      return `fail2ban ${op.action}`;
  }
}

// ── ufw command lines ────────────────────────────────────────────────────────

function q(value: string) {
  return shellQuote(value);
}

/** The ufw arguments for a rule, after the action. */
function ruleWords(r: {
  direction: string;
  log?: string;
  proto: string;
  port: string;
  fromPort?: string;
  app: string;
  fromApp?: string;
  from: string;
  to: string;
  iface?: string;
  ifaceOut?: string;
}): string[] {
  const words: string[] = [];
  if (r.direction === "fwd") {
    if (r.iface) words.push("in", "on", q(r.iface));
    if (r.ifaceOut) words.push("out", "on", q(r.ifaceOut));
  } else {
    words.push(r.direction);
    if (r.iface) words.push("on", q(r.iface));
  }
  if (r.log) words.push(r.log);
  // proto must not be given with an application profile.
  if (!r.app && !r.fromApp && r.proto !== "any") words.push("proto", r.proto);
  words.push("from", r.from === "any" ? "any" : q(r.from));
  if (r.fromApp) words.push("app", q(r.fromApp));
  else if (r.fromPort) words.push("port", q(r.fromPort));
  words.push("to", r.to === "any" ? "any" : q(r.to));
  if (r.app) words.push("app", q(r.app));
  else if (r.port) words.push("port", q(r.port));
  return words;
}

export function ufwAddCommand(op: Extract<FirewallOp, { op: "ufw_rule_add" }>): string {
  const words = ["ufw"];
  if (op.prepend) words.push("prepend");
  words.push(op.action);
  words.push(
    ...ruleWords({
      direction: op.direction,
      proto: op.app ? "any" : op.proto,
      port: op.port,
      app: op.app,
      from: op.from,
      to: op.to,
    }),
  );
  if (op.comment) words.push("comment", q(op.comment));
  return words.join(" ");
}

/**
 * Deletes by spec, not by number: numbers shift as rules come and go. A rule
 * that applies to both IPv4 and IPv6 is listed twice; one delete with
 * "from any to any" removes both, which is what removing it from the table
 * means.
 */
export function ufwDeleteCommand(rule: UfwRuleSpec): string {
  const words = ["ufw"];
  if (rule.direction === "fwd") words.push("route");
  words.push("delete", rule.action);
  words.push(
    ...ruleWords({
      direction: rule.direction,
      log: rule.log,
      proto: rule.proto,
      port: rule.port,
      fromPort: rule.from_port,
      app: rule.app,
      fromApp: rule.from_app,
      from: rule.from,
      to: rule.to,
      iface: rule.interface,
      ifaceOut: rule.interface_out,
    }),
  );
  return words.join(" ");
}

// ── Script pieces ────────────────────────────────────────────────────────────

const HEADER = "# Zenstier firewall: ";

/** A header comment from validated text; newlines could not occur, but strip anyway. */
function header(desc: string) {
  return HEADER + desc.replace(/[^\x20-\x7e]/g, "?");
}

/**
 * Exits 0 when the ufw rules allow SSH in on `port`: an allow or limit rule,
 * incoming, tcp or any protocol, whose port list covers it (an application
 * profile is stored with its resolved ports). Any source counts: the user
 * chose it.
 */
function sshRuleCheck(paths: FirewallPaths, port: number): string {
  const awk = `function covers(spec, p,   n, parts, i, r) {
  if (spec == "any") return 1
  n = split(spec, parts, ",")
  for (i = 1; i <= n; i++) {
    if (index(parts[i], ":")) { split(parts[i], r, ":"); if (p >= r[1] + 0 && p <= r[2] + 0) return 1 }
    else if (parts[i] + 0 == p) return 1
  }
  return 0
}
/^### tuple ### / {
  sub(/^### tuple ### /, "")
  n = split($0, f, " ")
  dir = f[n]
  if (dir ~ /^comment=/) dir = f[n - 1]
  if (f[1] !~ /^(allow|limit)/) next
  if (dir !~ /^in/) next
  if (f[2] != "tcp" && f[2] != "any") next
  if (covers(f[3], port)) found = 1
}
END { exit found ? 0 : 1 }`;
  const files = [`${paths.ufwDir}/user.rules`, `${paths.ufwDir}/user6.rules`].map(q).join(" ");
  return `awk -v port=${port} ${q(awk)} ${files} 2>/dev/null`;
}

/** Backs up ufw's state and schedules its restore; see revertScript. */
function rollbackSetup(paths: FirewallPaths, id: string, minutes: number, desc: string): string {
  const dir = `${paths.rollbackDir}/${id}`;
  return `rb_dir=${q(dir)}
# Rollbacks must not nest: a second backup would capture the first change,
# and the two reverts would then fight.
for pending in ${q(paths.rollbackDir)}/*/due; do
  if [ -f "$pending" ]; then
    echo "Another change is waiting to be kept or rolled back ($(basename "$(dirname "$pending")")). Keep it or let it revert first." >&2
    exit 3
  fi
done
mkdir -p "$rb_dir/files"
chmod 700 ${q(paths.rollbackDir)} "$rb_dir"
for f in user.rules user6.rules ufw.conf; do
  if [ -f ${q(paths.ufwDir)}/"$f" ]; then cp -p ${q(paths.ufwDir)}/"$f" "$rb_dir/files/$f"; fi
done
if [ -f ${q(paths.ufwDefaults)} ]; then cp -p ${q(paths.ufwDefaults)} "$rb_dir/files/default-ufw"; fi
cat > "$rb_dir/revert.sh" <<'ZS_REVERT'
${revertScript(paths)}
ZS_REVERT
printf '%s\\n' ${q(desc)} > "$rb_dir/what"
printf '%s\\n' "$(( $(date +%s) + ${minutes * 60} ))" > "$rb_dir/due"
if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ] && \\
  systemd-run --quiet --unit=${q(`zenstier-fw-revert-${id}`)} --on-active=${minutes * 60} \\
    --timer-property=AccuracySec=1s /bin/sh "$rb_dir/revert.sh"; then
  echo systemd > "$rb_dir/via"
else
  # No systemd: a sleeper in its own session, so the agent's kill of this
  # command's process group when it exits does not take it along.
  setsid /bin/sh -c 'sleep "$1"; exec /bin/sh "$2"' zenstier-fw-revert ${minutes * 60} "$rb_dir/revert.sh" </dev/null >/dev/null 2>&1 &
  echo "$!" > "$rb_dir/pid"
  echo sleep > "$rb_dir/via"
fi
echo "Rollback ${id} scheduled: reverting in ${minutes} min unless kept."`;
}

/**
 * Restores the backed-up files and re-applies them. A constant: it finds its
 * backup next to itself, and does nothing once "Keep changes" removed it.
 */
export function revertScript(paths: FirewallPaths): string {
  return `#!/bin/sh
# Zenstier: revert a firewall change that was not kept.
d=$(dirname "$0")
[ -f "$d/due" ] || exit 0
for f in user.rules user6.rules ufw.conf; do
  if [ -f "$d/files/$f" ]; then cp -p "$d/files/$f" ${q(paths.ufwDir)}/"$f"; fi
done
if [ -f "$d/files/default-ufw" ]; then cp -p "$d/files/default-ufw" ${q(paths.ufwDefaults)}; fi
if grep -q '^ENABLED=yes' ${q(`${paths.ufwDir}/ufw.conf`)}; then
  # "enable" on a running firewall does not re-read the rule files.
  if ufw status 2>/dev/null | grep -q '^Status: active'; then ufw reload; else ufw --force enable; fi
else
  ufw --force disable
fi
logger -t zenstier "firewall change $(basename "$d") reverted" 2>/dev/null || true
rm -rf "$d"`;
}

function keepScript(paths: FirewallPaths, id: string): string {
  return `rb_dir=${q(`${paths.rollbackDir}/${id}`)}
if [ ! -f "$rb_dir/due" ]; then
  echo "No pending rollback ${id}: it was already kept or reverted." >&2
  exit 3
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl stop ${q(`zenstier-fw-revert-${id}.timer`)} >/dev/null 2>&1 || true
fi
if [ -f "$rb_dir/pid" ]; then
  kill -- -"$(cat "$rb_dir/pid")" 2>/dev/null || true
fi
rm -rf "$rb_dir"
echo "Changes kept; rollback ${id} cancelled."`;
}

const UFW_PREAMBLE = `if ! command -v ufw >/dev/null 2>&1; then
  echo "ufw is not installed." >&2
  exit 3
fi`;

/** apply: commands joined with &&, so set -e (off inside `if`) is not relied on. */
function guarded(commands: string[], rollback: boolean): string {
  const body = commands.map((c) => `  ${c}`).join(" &&\n");
  if (!rollback) {
    return `if ! {\n${body}\n}; then\n  echo "The change failed." >&2\n  exit 1\nfi`;
  }
  return `if ! {\n${body}\n}; then
  echo "The change failed; restoring the previous rules now." >&2
  /bin/sh "$rb_dir/revert.sh" || true
  exit 1
fi`;
}

// ── fail2ban managed file ────────────────────────────────────────────────────

export interface ManagedConfig {
  /** Entries besides BASELINE_IGNOREIP. */
  ignoreip: string[];
  jails: JailSettings[];
}

const managedJailSchema = z.object({
  name: jailNameSchema,
  enabled: z.boolean(),
  maxretry: z.number().int().min(0).max(100).optional(),
  findtime: z.number().int().min(0).max(30 * DAY).optional(),
  bantime: z.number().int().min(0).max(365 * DAY).optional(),
});

/** What the inventory says the managed drop-in holds; untrusted. */
export const managedReportSchema = z.object({
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
  ignoreip: z.array(addressSchema).max(MAX_IGNOREIP + BASELINE_IGNOREIP.length).default([]),
  jails: z.array(managedJailSchema).max(MAX_MANAGED_JAILS).default([]),
});
export type ManagedReport = z.infer<typeof managedReportSchema>;

/**
 * The current managed config, from the inventory. Throws when the device
 * reports something this module would not have written, so a change never
 * silently rewrites it.
 */
export function managedFromReport(report: unknown): { config: ManagedConfig; sha256: string | null } {
  if (report === null || report === undefined) {
    return { config: { ignoreip: [], jails: [] }, sha256: null };
  }
  const parsed = managedReportSchema.safeParse(report);
  if (!parsed.success) {
    throw new Error(
      `The managed fail2ban file (${MANAGED_FILE_NAME}) holds values Zenstier does not accept; fix or remove it on the host`,
    );
  }
  const r = parsed.data;
  return {
    sha256: r.sha256,
    config: {
      ignoreip: r.ignoreip.filter((a) => !BASELINE_IGNOREIP.includes(a)),
      jails: r.jails.map((j) => ({
        jail: j.name,
        enabled: j.enabled,
        maxretry: j.maxretry || 5,
        findtime: j.findtime || 600,
        bantime: j.bantime || 600,
      })),
    },
  };
}

export function renderManagedFile(config: ManagedConfig): string {
  const lines = [
    "# Managed by Zenstier. Do not edit: changes from the dashboard replace",
    "# this file, and a hand edit makes the next change from the dashboard",
    "# refuse to run. Put local settings in jail.local instead.",
  ];
  const ignore = [...BASELINE_IGNOREIP, ...config.ignoreip.filter((a) => !BASELINE_IGNOREIP.includes(a))];
  lines.push("", "[DEFAULT]", `ignoreip = ${ignore.join(" ")}`);
  for (const j of [...config.jails].sort((a, b) => a.jail.localeCompare(b.jail))) {
    lines.push(
      "",
      `[${j.jail}]`,
      `enabled = ${j.enabled ? "true" : "false"}`,
      `maxretry = ${j.maxretry}`,
      `findtime = ${j.findtime}`,
      `bantime = ${j.bantime}`,
    );
  }
  return lines.join("\n") + "\n";
}

/** Applies an ignoreip or jail change to the managed config. */
export function applyManagedChange(
  config: ManagedConfig,
  op: Extract<FirewallOp, { op: "f2b_ignore_add" | "f2b_ignore_remove" | "f2b_jail" }>,
): ManagedConfig {
  switch (op.op) {
    case "f2b_ignore_add": {
      if (config.ignoreip.includes(op.address) || BASELINE_IGNOREIP.includes(op.address)) {
        throw new Error(`${op.address} is already ignored`);
      }
      if (config.ignoreip.length >= MAX_IGNOREIP) {
        throw new Error(`At most ${MAX_IGNOREIP} ignored addresses`);
      }
      return { ...config, ignoreip: [...config.ignoreip, op.address] };
    }
    case "f2b_ignore_remove": {
      if (!config.ignoreip.includes(op.address)) {
        throw new Error(`${op.address} is not in Zenstier's ignore list`);
      }
      return { ...config, ignoreip: config.ignoreip.filter((a) => a !== op.address) };
    }
    case "f2b_jail": {
      const others = config.jails.filter((j) => j.jail !== op.jail);
      if (others.length >= MAX_MANAGED_JAILS) {
        throw new Error(`At most ${MAX_MANAGED_JAILS} jails`);
      }
      const { op: _op, ...settings } = op;
      void _op;
      return { ...config, jails: [...others, settings] };
    }
  }
}

function managedFileScript(paths: FirewallPaths, content: string, expectedSha: string | null): string {
  const file = `${paths.fail2banJailD}/${MANAGED_FILE_NAME}`;
  return `f=${q(file)}
expected=${q(expectedSha ?? "absent")}
current=absent
if [ -e "$f" ]; then current=$(sha256sum "$f" | cut -d' ' -f1); fi
if [ "$current" != "$expected" ]; then
  echo "$f changed since the last inventory. Refresh the inventory and try again." >&2
  exit 3
fi
mkdir -p ${q(paths.fail2banJailD)}
if [ -e "$f" ]; then cp -p "$f" "$f.zenstier-prev"; fi
printf '%s' ${q(content)} > "$f.zenstier-new"
chmod 644 "$f.zenstier-new"
mv "$f.zenstier-new" "$f"
restore() {
  if [ -e "$f.zenstier-prev" ]; then mv "$f.zenstier-prev" "$f"; else rm -f "$f"; fi
}
if ! out=$(fail2ban-client -t 2>&1); then
  restore
  printf '%s\\n' "$out" >&2
  echo "fail2ban rejected the new configuration; the previous file is restored." >&2
  exit 1
fi
rm -f "$f.zenstier-prev"
if fail2ban-client ping >/dev/null 2>&1; then
  fail2ban-client reload
else
  echo "Configuration saved. fail2ban is not running; start it to apply."
fi`;
}

const F2B_PREAMBLE = `if ! command -v fail2ban-client >/dev/null 2>&1; then
  echo "fail2ban is not installed." >&2
  exit 3
fi`;

// ── Install ──────────────────────────────────────────────────────────────────

/** Like patch runs: a constant per package manager, never built from input. */
export function installCommand(packageManager: string | null | undefined, pkg: "ufw" | "fail2ban"): string | null {
  switch (packageManager) {
    case "dpkg":
      return `export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q -o DPkg::Lock::Timeout=300 ${pkg}`;
    case "rpm":
      return `if command -v dnf >/dev/null 2>&1; then
  dnf -y install ${pkg}
elif command -v yum >/dev/null 2>&1; then
  yum -y install ${pkg}
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install ${pkg}
else
  echo "No supported package manager found (dnf, yum, zypper)." >&2
  exit 1
fi`;
    case "apk":
      return `apk add --update-cache ${pkg}`;
    default:
      return null;
  }
}

// ── Script builder ───────────────────────────────────────────────────────────

export interface ScriptContext {
  paths?: FirewallPaths;
  /** Required with rollbackMinutes; a fresh random id per dispatch. */
  rollbackId?: string;
  /** For f2b ignoreip/jail changes: the managed file as last reported. */
  managed?: { config: ManagedConfig; sha256: string | null };
  /** For install. */
  packageManager?: string | null;
}

export interface BuiltScript {
  script: string;
  description: string;
  rollbackId?: string;
}

/**
 * Builds the script for one validated operation. Throws on a combination the
 * schema cannot see (missing context, script too long).
 */
export function buildFirewallScript(op: FirewallOp, ctx: ScriptContext = {}): BuiltScript {
  const paths = ctx.paths ?? DEFAULT_PATHS;
  const description = describeOp(op);
  const lines = [header(description), "set -eu", "export LC_ALL=C"];

  const rollbackMinutes = "rollbackMinutes" in op ? op.rollbackMinutes : undefined;
  let rollbackId: string | undefined;
  if (rollbackMinutes) {
    if (!ctx.rollbackId || !ROLLBACK_ID_PATTERN.test(ctx.rollbackId)) {
      throw new Error("A rollback needs a rollback id");
    }
    rollbackId = ctx.rollbackId;
  }

  const ufwChange = (commands: string[]) => {
    lines.push(UFW_PREAMBLE);
    if (rollbackId) lines.push(rollbackSetup(paths, rollbackId, rollbackMinutes!, description));
    lines.push(guarded(commands, rollbackId !== undefined));
  };

  switch (op.op) {
    case "ufw_rule_add":
      ufwChange([ufwAddCommand(op)]);
      break;
    case "ufw_rule_delete":
      // ufw exits 0 when nothing matched; say so instead of "done".
      ufwChange([
        `out=$(${ufwDeleteCommand(op.rule)} 2>&1)`,
        `printf '%s\\n' "$out"`,
        `{ printf '%s\\n' "$out" | grep -q 'Rule deleted' || { echo "No rule matched: it may already be gone." >&2; false; }; }`,
      ]);
      break;
    case "ufw_default":
      ufwChange([`ufw default ${op.policy} ${op.direction}`]);
      break;
    case "ufw_logging":
      ufwChange([`ufw logging ${op.level}`]);
      break;
    case "ufw_disable":
      ufwChange(["ufw disable"]);
      break;
    case "ufw_reload":
      ufwChange(["ufw reload"]);
      break;
    case "ufw_enable": {
      const commands: string[] = [];
      if (op.sshFrom) {
        commands.push(
          `ufw allow proto tcp from ${op.sshFrom === "any" ? "any" : q(op.sshFrom)} to any port ${op.sshPort} comment 'SSH, added by Zenstier before enabling'`,
        );
      }
      if (!op.force) {
        commands.push(
          `{ ${sshRuleCheck(paths, op.sshPort)} || { echo "Refusing to enable: no rule allows SSH in on port ${op.sshPort}, so enabling could lock you out. Add one, or enable without the check." >&2; false; }; }`,
        );
      }
      commands.push("ufw --force enable");
      ufwChange(commands);
      break;
    }
    case "ufw_keep":
      lines.push(keepScript(paths, op.rollbackId));
      break;
    case "install": {
      const cmd = installCommand(ctx.packageManager, op.package);
      if (!cmd) throw new Error(`Cannot install ${op.package}: package manager unknown or unsupported`);
      lines.push(cmd);
      if (op.package === "fail2ban") {
        lines.push(
          "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl enable --now fail2ban || true; fi",
        );
      }
      break;
    }
    case "f2b_ban":
      lines.push(F2B_PREAMBLE, `fail2ban-client set ${q(op.jail)} banip ${q(op.ip)}`);
      break;
    case "f2b_unban":
      lines.push(
        F2B_PREAMBLE,
        op.jail ? `fail2ban-client set ${q(op.jail)} unbanip ${q(op.ip)}` : `fail2ban-client unban ${q(op.ip)}`,
      );
      break;
    case "f2b_ignore_add":
    case "f2b_ignore_remove":
    case "f2b_jail": {
      if (!ctx.managed) throw new Error("The managed fail2ban configuration is unknown");
      const next = applyManagedChange(ctx.managed.config, op);
      lines.push(F2B_PREAMBLE, managedFileScript(paths, renderManagedFile(next), ctx.managed.sha256));
      break;
    }
    case "f2b_service":
      lines.push(
        F2B_PREAMBLE,
        op.action === "start"
          ? `if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl enable --now fail2ban
else
  fail2ban-client start
fi`
          : `if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now fail2ban
else
  fail2ban-client stop
fi`,
      );
      break;
  }

  const script = lines.join("\n");
  if (script.length > MAX_SCRIPT_LENGTH) {
    throw new Error("The generated script is too long");
  }
  return { script, description, rollbackId };
}

/** Timeout per operation: installs download packages, the rest is quick. */
export function timeoutFor(op: FirewallOp): number {
  return op.op === "install" ? 15 * 60_000 : 2 * 60_000;
}
