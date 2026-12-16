import { z } from "zod";
import { addressSchema } from "@/lib/firewall";

/**
 * Compliance rule definitions, shared by the server (validation, evaluation)
 * and the browser (forms, labels).
 *
 * A rule is a declaration about how a host should look, checked against the
 * inventory the agent already reports. Each type's parameters are stored as
 * JSON next to a `type` discriminator, so adding a type needs no migration.
 */

export const COMPLIANCE_SEVERITIES = ["INFO", "WARNING", "CRITICAL"] as const;
export type ComplianceSeverityName = (typeof COMPLIANCE_SEVERITIES)[number];

/** Numeric rank, also used as the threshold of COMPLIANCE alert rules. */
export const SEVERITY_RANK: Record<ComplianceSeverityName, number> = {
  INFO: 1,
  WARNING: 2,
  CRITICAL: 3,
};

export function severitiesAtLeast(rank: number): ComplianceSeverityName[] {
  return COMPLIANCE_SEVERITIES.filter((s) => SEVERITY_RANK[s] >= rank);
}

export const SEVERITY_LABELS: Record<ComplianceSeverityName, string> = {
  INFO: "Info",
  WARNING: "Warning",
  CRITICAL: "Critical",
};

export type ComplianceStatusName = "PASS" | "FAIL" | "UNKNOWN";

/** systemd unit names, without requiring the ".service" suffix. */
const serviceName = z
  .string()
  .trim()
  .min(1, "Service name is required")
  .max(256)
  .regex(/^[A-Za-z0-9@._:\\-]+$/, "Not a valid systemd unit name")
  .transform((s) => s.replace(/\.service$/, ""));

const packageName = z
  .string()
  .trim()
  .min(1, "Package name is required")
  .max(256)
  .regex(/^[A-Za-z0-9@._+:-]+$/, "Not a valid package name");

const jailName = z
  .string()
  .trim()
  .min(1, "Jail name is required")
  .max(64)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/, "Not a valid jail name");

/** IPv4/IPv6 address or CIDR, with the same strict parser as firewall changes. */
const sourceAddress = addressSchema;

export const ruleConfigSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("port_closed"),
    proto: z.enum(["tcp", "udp", "any"]).default("tcp"),
    port: z.coerce.number().int().min(1).max(65535),
    /** Ignore sockets bound only to loopback (127.0.0.0/8, ::1). */
    publicOnly: z.boolean().default(false),
  }),
  z.object({
    type: z.literal("service"),
    service: serviceName,
    expect: z.enum(["active", "inactive"]),
  }),
  z.object({
    type: z.literal("package"),
    package: packageName,
    expect: z.enum(["installed", "absent"]),
    /** Only meaningful with `installed`; compared with dpkg or rpm rules. */
    minVersion: z
      .string()
      .trim()
      .max(128)
      .regex(/^[0-9A-Za-z.+~^:_-]*$/, "Not a valid version string")
      .optional()
      .transform((v) => v || undefined),
  }),
  z.object({
    type: z.literal("no_security_updates"),
  }),
  z.object({
    type: z.literal("facts_fresh"),
    maxAgeHours: z.coerce.number().int().min(1).max(24 * 90),
  }),
  z.object({
    type: z.literal("firewall_enabled"),
  }),
  z.object({
    type: z.literal("firewall_default_incoming"),
    /** "deny" accepts deny or reject; "reject" requires reject. */
    expect: z.enum(["deny", "reject"]).default("deny"),
  }),
  z.object({
    type: z.literal("firewall_port_restricted"),
    proto: z.enum(["tcp", "udp", "any"]).default("tcp"),
    port: z.coerce.number().int().min(1).max(65535),
    /** Sources an allow rule may name; empty means the port must not be allowed at all. */
    allowedSources: z.array(sourceAddress).max(50).default([]),
  }),
  z.object({
    type: z.literal("fail2ban_running"),
  }),
  z.object({
    type: z.literal("fail2ban_jail_active"),
    jail: jailName,
  }),
  z.object({
    type: z.literal("agent_integrity"),
  }),
]);

export type RuleConfig = z.infer<typeof ruleConfigSchema>;
export type RuleType = RuleConfig["type"];

export const RULE_TYPE_LABELS: Record<RuleType, string> = {
  port_closed: "Port not listening",
  service: "Service state",
  package: "Package",
  no_security_updates: "No pending security updates",
  facts_fresh: "Inventory is recent",
  firewall_enabled: "Firewall enabled",
  firewall_default_incoming: "Firewall denies incoming by default",
  firewall_port_restricted: "Port allowed only from listed sources",
  fail2ban_running: "fail2ban running",
  fail2ban_jail_active: "fail2ban jail active",
  agent_integrity: "Agent integrity verified",
};

/** One line describing what the rule requires, for lists and notifications. */
export function describeRule(config: RuleConfig): string {
  switch (config.type) {
    case "port_closed": {
      const proto = config.proto === "any" ? "tcp/udp" : config.proto;
      return `Nothing listens on ${proto} ${config.port}${config.publicOnly ? " (loopback allowed)" : ""}`;
    }
    case "service":
      return config.expect === "active"
        ? `${config.service} is running`
        : `${config.service} is not running`;
    case "package":
      if (config.expect === "absent") return `${config.package} is not installed`;
      return config.minVersion
        ? `${config.package} ≥ ${config.minVersion} is installed`
        : `${config.package} is installed`;
    case "no_security_updates":
      return "No security updates are pending";
    case "facts_fresh":
      return `Inventory collected within ${config.maxAgeHours}h`;
    case "firewall_enabled":
      return "A host firewall is active";
    case "firewall_default_incoming":
      return config.expect === "reject"
        ? "Incoming traffic is rejected by default"
        : "Incoming traffic is denied by default";
    case "firewall_port_restricted": {
      const proto = config.proto === "any" ? "tcp/udp" : config.proto;
      return config.allowedSources.length
        ? `${proto} ${config.port} is allowed only from ${config.allowedSources.join(", ")}`
        : `${proto} ${config.port} is not allowed in`;
    }
    case "fail2ban_running":
      return "fail2ban is running";
    case "fail2ban_jail_active":
      return `fail2ban jail ${config.jail} is active`;
    case "agent_integrity":
      return "The agent's binary, units and config match their baseline";
  }
}

/**
 * Parses a stored config. Rows are validated on the way in, so a failure here
 * means the row predates a schema change; callers treat it as UNKNOWN.
 */
export function parseRuleConfig(type: string, config: unknown): RuleConfig | null {
  const parsed = ruleConfigSchema.safeParse({
    ...(config && typeof config === "object" ? config : {}),
    type,
  });
  return parsed.success ? parsed.data : null;
}
