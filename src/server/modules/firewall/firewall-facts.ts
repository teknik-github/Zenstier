import {
  fail2banFactsSchema,
  firewallFactsSchema,
  type Fail2banFacts,
  type FirewallFacts,
} from "@/lib/protocol";

/**
 * Reads stored firewall facts back through the wire schema. Null when the
 * column is empty (an agent that predates them) or does not parse.
 *
 * Kept apart from firewall.service.ts so the compliance and facts modules can
 * use it without an import cycle.
 */
export function firewallFrom(value: unknown): FirewallFacts | null {
  if (value === null || value === undefined) return null;
  const parsed = firewallFactsSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

export function fail2banFrom(value: unknown): Fail2banFacts | null {
  if (value === null || value === undefined) return null;
  const parsed = fail2banFactsSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}
