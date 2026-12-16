/**
 * Decisions for unattended AI runs (alert investigations, scheduled tasks):
 * dedupe, cooldowns, concurrency, run-as identity and due computation.
 *
 * Pure and import-free so the rules can be unit-tested with
 * `node --experimental-strip-types` (see automation-policy.test.mjs). The
 * services in investigation.service.ts and task.service.ts gather the facts
 * and act on the answers.
 */

// ── run-as identity ─────────────────────────────────────────────────────────

/**
 * Whether a member may still be the identity of an unattended run. Checked at
 * run time against the membership as it is then, never as it was when the
 * rule or task was set up: a member who left or lost `ai:use` stops being
 * borrowed the moment it happens.
 */
export type IdentityDecision =
  | { ok: true }
  | { ok: false; reason: "no_run_as" | "left_team" | "lacks_ai_use"; message: string };

export function runAsDecision(
  runAsUserId: string | null | undefined,
  membership: { permissions: readonly string[] } | null,
): IdentityDecision {
  if (!runAsUserId) {
    return { ok: false, reason: "no_run_as", message: "No member to run as; turn AI investigation off and on again." };
  }
  if (!membership) {
    return { ok: false, reason: "left_team", message: "The member it runs as is no longer in this team." };
  }
  if (!membership.permissions.includes("ai:use")) {
    return { ok: false, reason: "lacks_ai_use", message: "The member it runs as no longer has the Use the AI console permission." };
  }
  return { ok: true };
}

// ── investigations ──────────────────────────────────────────────────────────

export interface QueueFacts {
  /** The rule has "Investigate with AI" on. */
  enabled: boolean;
  aiConfigured: boolean;
  /** An investigation row already exists for this (rule, device, firedAt). */
  alreadyQueued: boolean;
  /** Last investigation (not skipped) touching this device, any rule. */
  lastForDeviceAt: Date | null;
  /** Last investigation (not skipped) of this rule, any device. */
  lastForRuleAt: Date | null;
  /** QUEUED or RUNNING investigations in the team right now. */
  pendingForTeam: number;
  now: Date;
  cooldownMs: number;
  maxPendingPerTeam: number;
}

/**
 * Whether a firing gets an investigation.
 *
 * - One per firing: a rule that stays FIRING is not re-investigated each
 *   minute, and the unique (rule, device, firedAt) row makes it hold even
 *   when two evaluations race.
 * - One per device and one per rule per cooldown: a fleet-wide outage pages
 *   once per device but costs one investigation, not a hundred.
 * - A bounded queue per team, so a storm cannot pile up work for hours.
 *
 * `record` says whether to keep a SKIPPED row, so the dashboard can show why
 * nothing ran; duplicates of the same firing leave no trace.
 */
export type QueueDecision = { queue: true } | { queue: false; reason: string; record: boolean };

export function queueDecision(f: QueueFacts): QueueDecision {
  if (!f.enabled) return { queue: false, reason: "AI investigation is off for this rule", record: false };
  if (f.alreadyQueued) return { queue: false, reason: "already investigated for this firing", record: false };
  if (!f.aiConfigured) return { queue: false, reason: "no AI provider is configured", record: true };
  const t = f.now.getTime();
  if (f.lastForDeviceAt && t - f.lastForDeviceAt.getTime() < f.cooldownMs) {
    return { queue: false, reason: "this device was investigated recently (cooldown)", record: true };
  }
  if (f.lastForRuleAt && t - f.lastForRuleAt.getTime() < f.cooldownMs) {
    return { queue: false, reason: "this rule was investigated recently (cooldown)", record: true };
  }
  if (f.pendingForTeam >= f.maxPendingPerTeam) {
    return { queue: false, reason: "too many investigations already waiting in this team", record: true };
  }
  return { queue: true };
}

/**
 * What to do with a queued investigation on this tick: start it when there is
 * capacity, wait otherwise, and give up once it is too old to be useful (a
 * diagnosis an hour after the page helps nobody and would read as current).
 */
export function startDecision(input: {
  inFlight: number;
  maxInFlight: number;
  queuedAt: Date;
  now: Date;
  maxQueueAgeMs: number;
}): "start" | "wait" | "expire" {
  if (input.now.getTime() - input.queuedAt.getTime() > input.maxQueueAgeMs) return "expire";
  return input.inFlight < input.maxInFlight ? "start" : "wait";
}

/**
 * A RUNNING row whose worker died never finishes on its own. After the turn
 * deadline plus slack it is certainly not running any more.
 */
export function isAbandoned(startedAt: Date | null, now: Date, turnTimeoutMs: number): boolean {
  if (!startedAt) return true;
  return now.getTime() - startedAt.getTime() > turnTimeoutMs + 60_000;
}

// ── scheduled tasks ─────────────────────────────────────────────────────────

export interface TaskTiming {
  status: "ACTIVE" | "PAUSED";
  nextRunAt: Date | null;
  manualRunRequestedAt: Date | null;
  cron: string;
}

/**
 * Whether a task runs on this tick and where its schedule moves to.
 *
 * Like command schedules, a missed window is not replayed: the next run is
 * computed from `now`, so a worker that was down for a day runs a five-minute
 * task once on recovery. "Run now" is a one-off that leaves the schedule
 * alone, and works on a paused task (it is an explicit human request).
 */
export function planTaskRun(
  task: TaskTiming,
  now: Date,
  nextRun: (cron: string, after: Date) => Date,
): { run: false } | { run: true; trigger: "schedule" | "manual"; nextRunAt: Date | null } {
  const scheduled = task.status === "ACTIVE" && task.nextRunAt !== null && task.nextRunAt.getTime() <= now.getTime();
  if (scheduled) return { run: true, trigger: "schedule", nextRunAt: nextRun(task.cron, now) };
  if (task.manualRunRequestedAt) return { run: true, trigger: "manual", nextRunAt: task.nextRunAt };
  return { run: false };
}

/**
 * Failures that should pause a task rather than be retried at the next slot:
 * the identity is gone, so every future run would fail the same way, and a
 * human must decide. Rate limits, quotas and provider errors are transient.
 */
export function shouldPauseTask(reason: string): boolean {
  return reason === "left_team" || reason === "lacks_ai_use" || reason === "forbidden";
}

// ── notifications ───────────────────────────────────────────────────────────

/**
 * Makes model text safe to post to a chat channel: no mass mentions
 * (`@everyone`, Slack's `<!channel>`), no Discord/Slack link-unfurl markup
 * tricks, bounded length. Device output can steer what the model writes, so
 * its answer gets the same suspicion as the output itself.
 */
export function sanitiseForChannel(text: string, limit: number): string {
  const cleaned = text
    .replace(/<!/g, "<​!")
    .replace(/<@/g, "<​@")
    .replace(/@(everyone|here|channel)\b/gi, "@​$1")
    .replace(/\r\n?/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  return cleaned.length > limit ? `${cleaned.slice(0, limit - 1)}…` : cleaned;
}

/** The fixed banner every AI notification starts with. */
export const AI_NOTICE = "AI-generated, may be wrong. Verify before acting; nothing was run.";

export function formatAiNotification(input: {
  heading: string;
  body: string;
  proposals: string[];
  link?: string | null;
  limit?: number;
}): string {
  const limit = input.limit ?? 3500;
  const proposals = input.proposals.slice(0, 5).map((c, i) => `${i + 1}. ${sanitiseForChannel(c.replace(/\s+/g, " "), 200)}`);
  const tail = [
    proposals.length
      ? `Proposed commands (not run; a member must review and run them in Zenstier):\n${proposals.join("\n")}${input.proposals.length > 5 ? `\n… and ${input.proposals.length - 5} more` : ""}`
      : "",
    input.link ? `Review: ${input.link}` : "",
  ]
    .filter(Boolean)
    .join("\n\n");
  const head = `🤖 ${input.heading}\n${AI_NOTICE}`;
  const room = Math.max(200, limit - head.length - tail.length - 8);
  const body = sanitiseForChannel(input.body || "(the assistant gave no answer)", room);
  return [head, body, tail].filter(Boolean).join("\n\n");
}
