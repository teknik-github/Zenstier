/**
 * Runbook content rules: normalisation, limits, merging a partial update,
 * change detection, stale-draft detection and a line diff for review.
 *
 * Pure and import-free for `node --experimental-strip-types` tests (see
 * runbook-rules.test.mjs). runbook.service.ts applies them.
 */

export const RUNBOOK_LIMITS = {
  title: 120,
  whenToUse: 1000,
  steps: 20_000,
  tags: 10,
  tagLength: 32,
  scripts: 10,
  rationale: 500,
} as const;

export interface RunbookContent {
  title: string;
  whenToUse: string;
  steps: string;
  tags: string[];
  /** Script ids, already resolved within the team. */
  scriptIds: string[];
}

export type Checked<T> = { ok: true; value: T } | { ok: false; error: string };

/** Lowercase, `a-z0-9._-` only, deduplicated, bounded. */
export function normaliseTags(tags: readonly string[]): string[] {
  const out: string[] = [];
  for (const raw of tags) {
    const tag = raw
      .toLowerCase()
      .trim()
      .replace(/\s+/g, "-")
      .replace(/[^a-z0-9._-]/g, "")
      .slice(0, RUNBOOK_LIMITS.tagLength);
    if (tag && !out.includes(tag)) out.push(tag);
    if (out.length === RUNBOOK_LIMITS.tags) break;
  }
  return out;
}

/**
 * Trims and validates. Steps keep their line structure (it is markdown);
 * other fields collapse whitespace.
 */
export function normaliseRunbook(input: {
  title: string;
  whenToUse: string;
  steps: string;
  tags?: readonly string[];
  scriptIds?: readonly string[];
}): Checked<RunbookContent> {
  const title = input.title.replace(/\s+/g, " ").trim();
  const whenToUse = input.whenToUse.replace(/\s+/g, " ").trim();
  const steps = input.steps.replace(/\r\n?/g, "\n").replace(/[ \t]+$/gm, "").replace(/\n{4,}/g, "\n\n\n").trim();
  if (title.length < 3) return { ok: false, error: "A runbook needs a title of at least 3 characters" };
  if (title.length > RUNBOOK_LIMITS.title) return { ok: false, error: `Titles are limited to ${RUNBOOK_LIMITS.title} characters` };
  if (!whenToUse) return { ok: false, error: "Say when to use this runbook" };
  if (whenToUse.length > RUNBOOK_LIMITS.whenToUse) {
    return { ok: false, error: `"When to use" is limited to ${RUNBOOK_LIMITS.whenToUse} characters` };
  }
  if (steps.length < 10) return { ok: false, error: "A runbook needs steps" };
  if (steps.length > RUNBOOK_LIMITS.steps) return { ok: false, error: `Steps are limited to ${RUNBOOK_LIMITS.steps} characters` };
  const scriptIds = [...new Set(input.scriptIds ?? [])];
  if (scriptIds.length > RUNBOOK_LIMITS.scripts) {
    return { ok: false, error: `At most ${RUNBOOK_LIMITS.scripts} linked scripts` };
  }
  return { ok: true, value: { title, whenToUse, steps, tags: normaliseTags(input.tags ?? []), scriptIds } };
}

/** A partial update applied over the current content; omitted fields stay. */
export function mergeUpdate(
  current: RunbookContent,
  patch: Partial<RunbookContent>,
): RunbookContent {
  return {
    title: patch.title ?? current.title,
    whenToUse: patch.whenToUse ?? current.whenToUse,
    steps: patch.steps ?? current.steps,
    tags: patch.tags ?? current.tags,
    scriptIds: patch.scriptIds ?? current.scriptIds,
  };
}

const FIELDS = ["title", "whenToUse", "steps", "tags", "scriptIds"] as const;
export type RunbookField = (typeof FIELDS)[number];

/** Fields that differ; tags and scripts compare as sets. */
export function changedFields(a: RunbookContent, b: RunbookContent): RunbookField[] {
  const sameSet = (x: string[], y: string[]) => x.length === y.length && x.every((v) => y.includes(v));
  return FIELDS.filter((f) => {
    const x = a[f];
    const y = b[f];
    return Array.isArray(x) && Array.isArray(y) ? !sameSet(x, y) : x !== y;
  });
}

/**
 * An update draft records the version it was written against. If the runbook
 * moved on since, accepting it would silently undo the newer change, so it is
 * refused; the reviewer edits the runbook directly or rejects the draft.
 */
export function draftBaseCheck(baseVersion: number | null, currentVersion: number): Checked<null> {
  if (baseVersion === null) return { ok: true, value: null };
  if (baseVersion !== currentVersion) {
    return {
      ok: false,
      error: `This draft was written against version ${baseVersion}, but the runbook is now at version ${currentVersion}. Reject it, or edit the runbook directly.`,
    };
  }
  return { ok: true, value: null };
}

export type DiffLine = { op: " " | "+" | "-"; text: string };

/**
 * Line diff (LCS) for the review screen. Bounded: past `maxLines` lines on
 * either side it falls back to "all removed, all added", which is still a
 * correct (if unhelpful) diff and keeps the work O(maxLines²).
 */
export function lineDiff(before: string, after: string, maxLines = 400): DiffLine[] {
  const a = before ? before.split("\n") : [];
  const b = after ? after.split("\n") : [];
  if (a.length > maxLines || b.length > maxLines) {
    return [...a.map((text) => ({ op: "-" as const, text })), ...b.map((text) => ({ op: "+" as const, text }))];
  }
  const n = a.length;
  const m = b.length;
  // lcs[i][j]: length of the LCS of a[i..] and b[j..].
  const lcs: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i]![j] = a[i] === b[j] ? lcs[i + 1]![j + 1]! + 1 : Math.max(lcs[i + 1]![j]!, lcs[i]![j + 1]!);
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ op: " ", text: a[i]! });
      i++;
      j++;
    } else if (lcs[i + 1]![j]! >= lcs[i]![j + 1]!) {
      out.push({ op: "-", text: a[i++]! });
    } else {
      out.push({ op: "+", text: b[j++]! });
    }
  }
  while (i < n) out.push({ op: "-", text: a[i++]! });
  while (j < m) out.push({ op: "+", text: b[j++]! });
  return out;
}

/** Plain-text rendering of a runbook for the model (the caller wraps it). */
export function renderRunbook(r: RunbookContent & { version: number }, extra: { scripts: string[]; provenance: string }): string {
  return [
    `title: ${r.title}`,
    `version: ${r.version} (${extra.provenance})`,
    `when to use: ${r.whenToUse}`,
    r.tags.length ? `tags: ${r.tags.join(", ")}` : null,
    extra.scripts.length ? `linked saved scripts: ${extra.scripts.join(", ")}` : null,
    "steps:",
    r.steps,
  ]
    .filter((x): x is string => x !== null)
    .join("\n");
}
