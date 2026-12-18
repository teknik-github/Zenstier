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

// ── Allowlist escape warnings ──────────────────────────────────────────────

/**
 * Commands that, given free arguments, run other programs or write any file
 * as root (the GTFOBins catalogue): `find * -exec sh`, `tar * --to-command`,
 * `awk 'BEGIN{system(...)}'`, `vim -c ':!sh'`, `env sh`, `cp x /etc/sudoers`,
 * `apt-get * -o APT::Update::Pre-Invoke::=sh`. The allowlist matches text,
 * so a wildcard after one of these lets a restricted role do anything.
 * Commands that only escape through an interactive pager (systemctl,
 * journalctl) are left out: the agent runs commands without a terminal.
 */
export const SHELL_ESCAPE_COMMANDS: ReadonlySet<string> = new Set([
  // Shells and command runners
  "sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "busybox",
  "env", "xargs", "nohup", "nice", "ionice", "timeout", "time", "stdbuf", "setsid",
  "taskset", "flock", "watch", "script", "chroot", "unshare", "nsenter", "sudo", "su",
  "doas", "runuser", "systemd-run", "strace", "ltrace", "gdb", "expect", "tmux", "screen",
  // Interpreters
  "python", "perl", "ruby", "php", "node", "nodejs", "lua", "tclsh", "wish", "awk", "gawk",
  "mawk", "nawk", "sed", "jq", "bc", "dc",
  // Editors and pagers that run commands from their arguments
  "vi", "vim", "nvim", "view", "rvim", "ex", "ed", "emacs", "nano", "pico", "less", "more",
  "man",
  // File tools that execute or write anywhere
  "find", "tar", "zip", "unzip", "cpio", "rsync", "scp", "sftp", "ssh", "cp", "mv", "tee",
  "dd", "install", "ln", "chmod", "chown", "truncate", "curl", "wget", "openssl", "socat",
  "nc", "ncat", "netcat", "git", "make", "crontab", "at",
  // Package managers (hooks, scripts, local packages)
  "apt", "apt-get", "aptitude", "dpkg", "yum", "dnf", "rpm", "zypper", "apk", "pacman", "snap",
  "pip", "npm", "npx", "gem", "cargo", "go",
  // Containers and orchestration
  "docker", "podman", "ctr", "nerdctl", "kubectl", "lxc",
]);

export interface AllowlistWarning {
  pattern: string;
  reason: string;
}

/** The pattern's command word, lower-cased, path and version suffix removed. */
function commandWord(pattern: string): string {
  const first = pattern.trim().split(/\s+/)[0] ?? "";
  const base = first.slice(first.lastIndexOf("/") + 1).toLowerCase();
  // python3, python3.11, pip3, php8.2 → python, pip, php
  return base.replace(/[\d.]+$/, "");
}

function hasWildcard(text: string): boolean {
  return tokenize(text).some((t) => t.kind !== "char");
}

/**
 * Allowlist entries that let a restricted role escape the list: a wildcard
 * in the command name itself (`bash*`, `py*`, `*`), or a wildcard argument
 * to a command in SHELL_ESCAPE_COMMANDS. A warning, not a refusal: an
 * operator may accept it knowingly (e.g. on hosts without the tool), and a
 * list free of warnings is still only text matching.
 */
export function allowlistEscapeWarnings(patterns: string[]): AllowlistWarning[] {
  const out: AllowlistWarning[] = [];
  for (const raw of patterns) {
    const pattern = raw.trim();
    const first = pattern.split(/\s+/)[0] ?? "";
    if (hasWildcard(first)) {
      out.push({ pattern, reason: "the command name itself is a wildcard, so it matches other programs (a shell, an interpreter)" });
      continue;
    }
    const word = commandWord(pattern);
    if (SHELL_ESCAPE_COMMANDS.has(word) && hasWildcard(pattern.slice(first.length))) {
      out.push({
        pattern,
        reason: `${word} with free arguments can start a shell, run code or write any file as root`,
      });
    }
  }
  return out;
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
  /** CONDITIONAL: hold terminal sessions. Ignored by OFF and ALL. */
  requireForTerminal: boolean;
  /** CONDITIONAL: hold file pushes. Ignored by OFF and ALL. */
  requireForFilePush: boolean;
  /**
   * Hold every command an operator runs from an AI proposal, in every mode.
   * The proposal may have been steered by untrusted device output, so by
   * default a second member looks at it. ALL holds them anyway.
   */
  requireForAiProposals: boolean;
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
  origin: { aiProposal?: boolean } = {},
): { required: boolean; reasons: string[] } {
  if (origin.aiProposal && policy.requireForAiProposals && policy.mode !== "ALL") {
    const rest = evaluatePolicy(policy, command, targetCount);
    return {
      required: true,
      reasons: ["proposed by the AI assistant (team holds AI proposals for review)", ...rest.reasons],
    };
  }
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

// ── Actions outside dispatchCommand ─────────────────────────────────────────

/** The paths that do not go through `dispatchCommand` but are gated too. */
export type GatedAction = "TERMINAL" | "FILE_PUSH" | "FILE_PULL" | "AGENT_UPDATE";

/**
 * Whether a role may take an action at all.
 *
 * A role with a non-empty command allowlist is restricted. A shell, or a file
 * written anywhere as root, escapes any allowlist, so such roles cannot open
 * terminals or push files. Pulling is denied too: an allowlist that permits
 * only `uptime` must not be able to read /etc/shadow. An agent update only
 * installs a release signed with the build key, so it stays allowed.
 */
export function isActionAllowedForRole(action: GatedAction, allowlist: string[]): boolean {
  if (allowlist.length === 0) return true;
  return action === "AGENT_UPDATE";
}

/**
 * Decides whether an action outside `dispatchCommand` needs a second member.
 *
 * ALL holds every action. CONDITIONAL holds terminals and file pushes unless
 * the team turned that off; pulls and signed agent updates are not risky
 * enough to hold under CONDITIONAL.
 */
export function evaluateActionPolicy(
  policy: ApprovalPolicy,
  action: GatedAction,
): { required: boolean; reasons: string[] } {
  if (policy.mode === "OFF") return { required: false, reasons: [] };
  if (policy.mode === "ALL") {
    return { required: true, reasons: ["team requires approval for every action"] };
  }
  if (action === "TERMINAL" && policy.requireForTerminal) {
    return { required: true, reasons: ["team requires approval to open a terminal"] };
  }
  if (action === "FILE_PUSH" && policy.requireForFilePush) {
    return { required: true, reasons: ["team requires approval to write files to devices"] };
  }
  return { required: false, reasons: [] };
}

// ── Policy changes ──────────────────────────────────────────────────────────

const MODE_RANK: Record<ApprovalModeValue, number> = { OFF: 0, CONDITIONAL: 1, ALL: 2 };

const MODE_NAMES: Record<ApprovalModeValue, string> = {
  OFF: "off",
  CONDITIONAL: "risky commands",
  ALL: "every command",
};

const normalisePattern = (p: string) => p.trim().toLowerCase();

/**
 * How `after` holds less than `before`, one phrase per difference. Empty when
 * the change only tightens the policy (or changes nothing that matters).
 *
 * Only what the new mode reads is compared: ALL ignores patterns, threshold
 * and toggles, so editing them under ALL weakens nothing, and moving off ALL
 * later is itself a weakening that a second member reviews in full.
 *
 * The TTL is not compared. A longer TTL lets a request wait longer, but every
 * held action still needs a different member to approve it, so it cannot let
 * anything through alone; a shorter one would only make requests lapse.
 */
export function policyWeakenings(before: ApprovalPolicy, after: ApprovalPolicy): string[] {
  // The AI-proposal hold applies in every mode, so it is compared whatever
  // the modes are; under ALL it is moot, since ALL holds everything.
  const ai =
    before.requireForAiProposals && !after.requireForAiProposals && after.mode !== "ALL"
      ? ["AI-proposed commands no longer need approval"]
      : [];
  if (MODE_RANK[after.mode] < MODE_RANK[before.mode]) {
    return [`mode lowered from ${MODE_NAMES[before.mode]} to ${MODE_NAMES[after.mode]}`, ...ai];
  }
  if (after.mode !== "CONDITIONAL" || before.mode !== "CONDITIONAL") return ai;

  const out: string[] = [...ai];
  const kept = new Set(after.patterns.map(normalisePattern));
  const removed = before.patterns.filter((p) => !kept.has(normalisePattern(p)));
  if (removed.length) {
    out.push(
      `risky pattern${removed.length === 1 ? "" : "s"} removed: ${removed.map((p) => `"${p}"`).join(", ")}`,
    );
  }
  if (before.deviceThreshold !== null) {
    if (after.deviceThreshold === null) {
      out.push(`device threshold removed (was ${before.deviceThreshold})`);
    } else if (after.deviceThreshold > before.deviceThreshold) {
      out.push(`device threshold raised from ${before.deviceThreshold} to ${after.deviceThreshold}`);
    }
  }
  if (before.requireForTerminal && !after.requireForTerminal) {
    out.push("terminals no longer need approval");
  }
  if (before.requireForFilePush && !after.requireForFilePush) {
    out.push("file pushes no longer need approval");
  }
  return out;
}

/** True when the two policies would hold exactly the same things. */
export function samePolicy(a: ApprovalPolicy, b: ApprovalPolicy): boolean {
  const patterns = (p: ApprovalPolicy) => [...p.patterns].sort().join("\n");
  return (
    a.mode === b.mode &&
    patterns(a) === patterns(b) &&
    a.deviceThreshold === b.deviceThreshold &&
    a.ttlMinutes === b.ttlMinutes &&
    a.requireForTerminal === b.requireForTerminal &&
    a.requireForFilePush === b.requireForFilePush &&
    a.requireForAiProposals === b.requireForAiProposals
  );
}
