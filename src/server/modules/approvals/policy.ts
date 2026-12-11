/**
 * Command patterns for role allowlists, and the approval policy decision.
 *
 * Patterns are globs, not regular expressions: they are written by team
 * admins and evaluated on the shared server, and a user-supplied regex can
 * backtrack catastrophically on an 8 KB command. Matching here is a dynamic
 * programme, O(pattern × command), whatever the input.
 *
 *   *   any run of characters (see below for allowlists)
 *   ?   exactly one character
 *   \   escapes the next character, so `\*` is a literal asterisk
 *
 * Kept free of server-only imports so it can be unit-tested with
 * `node --experimental-strip-types` (see policy.test.mjs).
 */

export const MAX_PATTERNS = 50;
export const MAX_PATTERN_LENGTH = 200;

/**
 * Characters that chain, substitute or redirect in a shell.
 *
 * In an allowlist, `*` and `?` never match these: otherwise
 * `systemctl status *` would also allow `systemctl status x; rm -rf /`. A
 * pattern that needs one must spell it out literally, e.g. `ps aux | grep *`.
 */
const SHELL_OPERATORS = new Set([";", "&", "|", "<", ">", "`", "$", "(", ")", "\n", "\r"]);

type Token = { kind: "star" } | { kind: "one" } | { kind: "char"; ch: string };

function tokenize(pattern: string): Token[] {
  const tokens: Token[] = [];
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === "\\" && i + 1 < pattern.length) {
      tokens.push({ kind: "char", ch: pattern[++i]! });
    } else if (ch === "*") {
      // Consecutive stars are one star.
      if (tokens.at(-1)?.kind !== "star") tokens.push({ kind: "star" });
    } else if (ch === "?") {
      tokens.push({ kind: "one" });
    } else {
      tokens.push({ kind: "char", ch });
    }
  }
  return tokens;
}

/**
 * Glob match by dynamic programming over (pattern position, text position).
 *
 * `anchored` requires the whole text to match; otherwise a match anywhere in
 * the text counts. `wildOk` decides which characters a wildcard may consume.
 */
function globMatch(
  pattern: string,
  text: string,
  anchored: boolean,
  wildOk: (ch: string) => boolean,
): boolean {
  const tokens = tokenize(pattern);
  const n = text.length;

  // row[j]: the tokens so far match some text ending at position j (and
  // starting at 0 when anchored, anywhere otherwise).
  let row = new Uint8Array(n + 1);
  if (anchored) row[0] = 1;
  else row.fill(1);

  for (const token of tokens) {
    const next = new Uint8Array(n + 1);
    let any = false;
    if (token.kind === "star") {
      next[0] = row[0]!;
      for (let j = 1; j <= n; j++) {
        next[j] =
          row[j] || (next[j - 1] && wildOk(text[j - 1]!)) ? 1 : 0;
      }
    } else {
      for (let j = 1; j <= n; j++) {
        if (!row[j - 1]) continue;
        const ch = text[j - 1]!;
        if (token.kind === "one" ? wildOk(ch) : ch === token.ch) next[j] = 1;
      }
    }
    for (let j = 0; j <= n; j++) {
      if (next[j]) {
        any = true;
        break;
      }
    }
    if (!any) return false;
    row = next;
  }

  if (anchored) return row[n] === 1;
  return row.some((v) => v === 1);
}

const notOperator = (ch: string) => !SHELL_OPERATORS.has(ch);
const anyChar = () => true;

/**
 * True when the whole command matches at least one allowlist pattern.
 * An empty allowlist means the role is unrestricted.
 */
export function isAllowedByAllowlist(command: string, allowlist: string[]): boolean {
  if (allowlist.length === 0) return true;
  const text = command.trim();
  return allowlist.some((p) => globMatch(p, text, true, notOperator));
}

/**
 * The risky patterns that occur anywhere in the command, case-insensitively.
 *
 * This is a tripwire, not a sandbox: quoting or aliases can disguise any
 * command. Teams that need a guarantee should require approval for all
 * commands, or use role allowlists.
 */
export function matchRiskyPatterns(command: string, patterns: string[]): string[] {
  const text = command.toLowerCase();
  return patterns.filter((p) => globMatch(p.toLowerCase(), text, false, anyChar));
}

/** Splits a textarea into patterns: one per line, blank lines dropped. */
export function parsePatternList(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

/** Returns an error message, or null when the list is acceptable. */
export function validatePatternList(patterns: string[]): string | null {
  if (patterns.length > MAX_PATTERNS) {
    return `At most ${MAX_PATTERNS} patterns`;
  }
  for (const p of patterns) {
    if (p.length > MAX_PATTERN_LENGTH) {
      return `Patterns are limited to ${MAX_PATTERN_LENGTH} characters`;
    }
    if (!p.trim()) return "Patterns cannot be blank";
    if (/[\r\n]/.test(p)) return "A pattern cannot span lines";
  }
  return null;
}

// ── Approval policy ─────────────────────────────────────────────────────────

export type ApprovalModeValue = "OFF" | "CONDITIONAL" | "ALL";

export interface ApprovalPolicy {
  mode: ApprovalModeValue;
  /** Risky-command globs, matched anywhere in the command. */
  patterns: string[];
  /** More targets than this needs approval. Null disables the check. */
  deviceThreshold: number | null;
  ttlMinutes: number;
}

export const MIN_TTL_MINUTES = 5;
export const MAX_TTL_MINUTES = 24 * 60;

/**
 * Decides whether a dispatch must wait for a second member.
 *
 * `reasons` is shown to the approver, so it names exactly what tripped.
 */
export function evaluatePolicy(
  policy: ApprovalPolicy,
  command: string,
  targetCount: number,
): { required: boolean; reasons: string[] } {
  if (policy.mode === "OFF") return { required: false, reasons: [] };
  if (policy.mode === "ALL") {
    return { required: true, reasons: ["team requires approval for every command"] };
  }

  const reasons = matchRiskyPatterns(command, policy.patterns).map(
    (p) => `matches risky pattern "${p}"`,
  );
  if (policy.deviceThreshold !== null && targetCount > policy.deviceThreshold) {
    reasons.push(
      `targets ${targetCount} devices (more than ${policy.deviceThreshold})`,
    );
  }
  return { required: reasons.length > 0, reasons };
}
