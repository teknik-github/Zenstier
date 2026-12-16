/**
 * Cost estimates and quota windows for AI usage.
 *
 * Pure, so it can be unit-tested with `node --experimental-strip-types`
 * (see pricing.test.mjs).
 */

export interface TokenCounts {
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
}

export interface Prices {
  /** Per million uncached prompt tokens. */
  input: number;
  /** Per million cached prompt tokens; defaults to `input`. */
  cachedInput?: number;
  /** Per million completion tokens. */
  output: number;
}

/**
 * Estimated cost, or null when no prices are configured.
 *
 * Cached tokens are part of `promptTokens` in every provider's accounting, so
 * they are subtracted before the uncached rate applies.
 */
export function estimateCost(t: TokenCounts, prices: Prices): number | null {
  if (!prices.input && !prices.output && !prices.cachedInput) return null;
  const cached = Math.min(Math.max(0, t.cachedTokens), Math.max(0, t.promptTokens));
  const uncached = Math.max(0, t.promptTokens - cached);
  const cachedRate = prices.cachedInput ?? prices.input;
  const cost =
    (uncached * prices.input + cached * cachedRate + Math.max(0, t.completionTokens) * prices.output) /
    1_000_000;
  // Rounded to a millionth so sums do not accumulate float noise.
  return Math.round(cost * 1_000_000) / 1_000_000;
}

/** Tokens that count against a quota: prompt plus completion. */
export function billableTokens(t: Pick<TokenCounts, "promptTokens" | "completionTokens">): number {
  return Math.max(0, t.promptTokens) + Math.max(0, t.completionTokens);
}

/** Start of the calendar month (UTC) containing `at`; quotas reset then. */
export function monthStartUtc(at: Date): Date {
  return new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth(), 1));
}

/**
 * What is left of a monthly quota. Null quota means unlimited (Infinity).
 * Never negative.
 */
export function quotaRemaining(quota: number | null, used: number): number {
  if (quota === null) return Number.POSITIVE_INFINITY;
  return Math.max(0, quota - used);
}

/** "1.2k", "3.4M": compact token counts for the usage page. */
export function formatTokens(n: number): string {
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`;
  return `${(n / 1_000_000).toFixed(n < 10_000_000 ? 2 : 1)}M`;
}
