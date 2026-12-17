import { hostAccessFactsSchema, type HostAccessFacts } from "@/lib/protocol";

/**
 * Reads a stored host access report back through the wire schema. Null when
 * the column is empty (an agent that predates it) or does not parse.
 *
 * Kept apart from the services so pages, the AI tools and the facts module
 * can use it without an import cycle.
 */
export function hostAccessFrom(value: unknown): HostAccessFacts | null {
  if (value === null || value === undefined) return null;
  const parsed = hostAccessFactsSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}
