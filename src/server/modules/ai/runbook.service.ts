import "server-only";
import type { Prisma } from "@/generated/prisma/client";
import { AuditAction, RunbookDraftStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import type { Permission } from "@/server/modules/teams/permissions";
import {
  changedFields,
  draftBaseCheck,
  mergeUpdate,
  normaliseRunbook,
  renderRunbook,
  RUNBOOK_LIMITS,
  type RunbookContent,
} from "./runbook-rules";

/**
 * The team runbook library ("skills" in agent CLIs): procedures with when to
 * use them, markdown steps and linked saved scripts, versioned.
 *
 * Members with `ai:manage_runbooks` write and edit runbooks. The model can
 * only draft (propose_runbook, propose_runbook_update): a draft is invisible
 * to search and to the model until such a member accepts it, because what
 * the model writes may have been steered by device output. Accepted text is
 * still handed back to the model as untrusted data (get_runbook goes through
 * the tool wrapper like every other result), and a step is never executed by
 * being in a runbook: running anything is a proposal and a human click.
 */

export class RunbookError extends Error {
  constructor(
    message: string,
    readonly code: "invalid" | "forbidden" | "not_found" | "conflict" = "invalid",
  ) {
    super(message);
    this.name = "RunbookError";
  }
}

export interface RunbookActor {
  userId: string;
  teamId: string;
  permissions: ReadonlySet<Permission>;
}

/** Drafts waiting in a team; past this the model is told to stop. */
export const MAX_PENDING_DRAFTS = 50;
export const MAX_DRAFTS_PER_TURN = 3;

function requireManager(actor: RunbookActor) {
  if (!actor.permissions.has("ai:manage_runbooks")) {
    throw new RunbookError("Your role cannot manage runbooks", "forbidden");
  }
}

function checked(input: Parameters<typeof normaliseRunbook>[0]): RunbookContent {
  const r = normaliseRunbook(input);
  if (!r.ok) throw new RunbookError(r.error);
  return r.value;
}

async function audit(actor: { userId: string; teamId: string }, action: AuditAction, targetId: string, metadata: Prisma.InputJsonObject) {
  await prisma.auditLog.create({
    data: { userId: actor.userId, teamId: actor.teamId, action, targetType: "runbook", targetId, metadata },
  });
}

/** Saved scripts in the team by id; unknown or archived ones are refused. */
async function resolveScriptIds(teamId: string, ids: readonly string[]): Promise<string[]> {
  if (ids.length === 0) return [];
  const found = await prisma.script.findMany({
    where: { teamId, id: { in: [...ids] }, archivedAt: null },
    select: { id: true },
  });
  if (found.length !== new Set(ids).size) throw new RunbookError("A linked script is not in this team or is archived");
  return found.map((s) => s.id);
}

/** For the model, which names scripts; unknown names are dropped and reported. */
async function resolveScriptNames(teamId: string, names: readonly string[]) {
  if (names.length === 0) return { ids: [] as string[], unknown: [] as string[] };
  const found = await prisma.script.findMany({
    where: { teamId, name: { in: [...names] }, archivedAt: null },
    select: { id: true, name: true },
  });
  return { ids: found.map((s) => s.id), unknown: names.filter((n) => !found.some((s) => s.name === n)) };
}

export async function scriptNames(teamId: string, ids: readonly string[]): Promise<Map<string, string>> {
  if (ids.length === 0) return new Map();
  const rows = await prisma.script.findMany({ where: { teamId, id: { in: [...ids] } }, select: { id: true, name: true } });
  return new Map(rows.map((r) => [r.id, r.name]));
}

export async function userLabels(ids: readonly (string | null | undefined)[]): Promise<Map<string, string>> {
  const unique = [...new Set(ids.filter((x): x is string => Boolean(x)))];
  if (unique.length === 0) return new Map();
  const rows = await prisma.user.findMany({ where: { id: { in: unique } }, select: { id: true, email: true, name: true } });
  return new Map(rows.map((u) => [u.id, u.name ? `${u.name} (${u.email})` : u.email]));
}

function searchWhere(teamId: string, query?: string, tag?: string): Prisma.RunbookWhereInput {
  const words = (query ?? "").toLowerCase().split(/\s+/).filter((w) => w.length >= 2).slice(0, 5);
  return {
    teamId,
    ...(tag ? { tags: { has: tag.toLowerCase() } } : {}),
    AND: words.map((w) => ({
      OR: [
        { title: { contains: w, mode: "insensitive" as const } },
        { whenToUse: { contains: w, mode: "insensitive" as const } },
        { steps: { contains: w, mode: "insensitive" as const } },
        { tags: { has: w } },
      ],
    })),
  };
}

// ── reading ─────────────────────────────────────────────────────────────────

export function listRunbooks(teamId: string, opts: { query?: string; tag?: string } = {}) {
  return prisma.runbook.findMany({
    where: searchWhere(teamId, opts.query, opts.tag),
    orderBy: { updatedAt: "desc" },
    take: 200,
  });
}

export async function getRunbookDetail(teamId: string, id: string) {
  const runbook = await prisma.runbook.findFirst({
    where: { id, teamId },
    include: { versions: { orderBy: { version: "desc" }, take: 50 } },
  });
  if (!runbook) throw new RunbookError("Runbook not found", "not_found");
  return runbook;
}

export function listDrafts(teamId: string, status: RunbookDraftStatus = RunbookDraftStatus.PROPOSED) {
  return prisma.runbookDraft.findMany({
    where: { teamId, status },
    orderBy: { createdAt: "desc" },
    take: 100,
    include: {
      runbook: { select: { id: true, title: true, whenToUse: true, steps: true, tags: true, scriptIds: true, version: true } },
    },
  });
}

// ── members ─────────────────────────────────────────────────────────────────

export interface RunbookInput {
  title: string;
  whenToUse: string;
  steps: string;
  tags: string[];
  scriptIds: string[];
}

export async function createRunbook(actor: RunbookActor, input: RunbookInput) {
  requireManager(actor);
  const content = checked({ ...input, scriptIds: await resolveScriptIds(actor.teamId, input.scriptIds) });
  const runbook = await prisma.runbook.create({
    data: {
      teamId: actor.teamId,
      ...content,
      version: 1,
      createdById: actor.userId,
      updatedById: actor.userId,
      versions: { create: { version: 1, ...content, source: "user", authorId: actor.userId, changeNote: "created" } },
    },
  });
  await audit(actor, AuditAction.RUNBOOK_UPDATED, runbook.id, { title: content.title, version: 1, created: true });
  return runbook;
}

/**
 * A member's edit. `expectedVersion` is what their form was loaded from: an
 * edit over someone else's newer change is refused rather than lost.
 */
export async function updateRunbook(
  actor: RunbookActor,
  id: string,
  input: RunbookInput & { expectedVersion: number; changeNote?: string },
) {
  requireManager(actor);
  const current = await prisma.runbook.findFirst({ where: { id, teamId: actor.teamId } });
  if (!current) throw new RunbookError("Runbook not found", "not_found");
  const content = checked({ ...input, scriptIds: await resolveScriptIds(actor.teamId, input.scriptIds) });
  const changed = changedFields(current, content);
  if (changed.length === 0) throw new RunbookError("Nothing changed");
  const version = await bumpVersion(current.id, input.expectedVersion, content, {
    source: "user",
    authorId: actor.userId,
    reviewerId: null,
    sessionId: null,
    draftId: null,
    changeNote: (input.changeNote ?? "").trim().slice(0, RUNBOOK_LIMITS.rationale),
    updatedById: actor.userId,
  });
  await audit(actor, AuditAction.RUNBOOK_UPDATED, id, { title: content.title, version, changed });
  return version;
}

async function bumpVersion(
  runbookId: string,
  expectedVersion: number,
  content: RunbookContent,
  meta: {
    source: string;
    authorId: string | null;
    reviewerId: string | null;
    sessionId: string | null;
    draftId: string | null;
    changeNote: string;
    updatedById: string;
  },
): Promise<number> {
  const next = expectedVersion + 1;
  return prisma.$transaction(async (tx) => {
    // Conditional on the version: a concurrent edit makes this match nothing.
    const { count } = await tx.runbook.updateMany({
      where: { id: runbookId, version: expectedVersion },
      data: { ...content, version: next, updatedById: meta.updatedById },
    });
    if (count === 0) {
      throw new RunbookError("The runbook changed while you were editing; reload and try again", "conflict");
    }
    await tx.runbookVersion.create({
      data: {
        runbookId,
        version: next,
        ...content,
        source: meta.source,
        authorId: meta.authorId,
        reviewerId: meta.reviewerId,
        sessionId: meta.sessionId,
        draftId: meta.draftId,
        changeNote: meta.changeNote,
      },
    });
    return next;
  });
}

export async function deleteRunbook(actor: RunbookActor, id: string) {
  requireManager(actor);
  const runbook = await prisma.runbook.findFirst({ where: { id, teamId: actor.teamId }, select: { id: true, title: true, version: true } });
  if (!runbook) throw new RunbookError("Runbook not found", "not_found");
  await prisma.runbook.delete({ where: { id } });
  await audit(actor, AuditAction.RUNBOOK_DELETED, id, { title: runbook.title, version: runbook.version });
}

// ── model drafts ────────────────────────────────────────────────────────────

export interface DraftOrigin {
  teamId: string;
  /** The member whose session drafted it. */
  userId: string;
  sessionId: string;
}

async function assertRoomForDraft(teamId: string) {
  const pending = await prisma.runbookDraft.count({ where: { teamId, status: RunbookDraftStatus.PROPOSED } });
  if (pending >= MAX_PENDING_DRAFTS) {
    throw new RunbookError(`${pending} runbook drafts are already waiting for review; ask a member to review them first`);
  }
}

async function sessionChannel(origin: DraftOrigin): Promise<string> {
  const s = await prisma.aiSession.findFirst({
    where: { id: origin.sessionId, teamId: origin.teamId, userId: origin.userId },
    select: { channel: true },
  });
  return s?.channel ?? "web";
}

export async function proposeRunbook(
  origin: DraftOrigin,
  input: { title: string; whenToUse: string; steps: string; tags: string[]; scripts: string[]; rationale: string },
) {
  await assertRoomForDraft(origin.teamId);
  const scripts = await resolveScriptNames(origin.teamId, input.scripts);
  const content = checked({ ...input, scriptIds: scripts.ids });
  const draft = await prisma.runbookDraft.create({
    data: {
      teamId: origin.teamId,
      ...content,
      rationale: input.rationale.slice(0, RUNBOOK_LIMITS.rationale),
      proposedById: origin.userId,
      sessionId: origin.sessionId,
      channel: await sessionChannel(origin),
    },
  });
  await audit(origin, AuditAction.RUNBOOK_PROPOSED, draft.id, {
    title: content.title,
    draftId: draft.id,
    sessionId: origin.sessionId,
    new: true,
  });
  return { draft, unknownScripts: scripts.unknown };
}

export async function proposeRunbookUpdate(
  origin: DraftOrigin,
  runbookId: string,
  patch: { title?: string; whenToUse?: string; steps?: string; tags?: string[]; scripts?: string[]; rationale: string },
) {
  const current = await prisma.runbook.findFirst({ where: { id: runbookId, teamId: origin.teamId } });
  if (!current) throw new RunbookError(`No runbook "${runbookId}" in this team. Use search_runbooks to find one.`, "not_found");
  await assertRoomForDraft(origin.teamId);
  const scripts = patch.scripts ? await resolveScriptNames(origin.teamId, patch.scripts) : null;
  const merged = mergeUpdate(current, {
    title: patch.title,
    whenToUse: patch.whenToUse,
    steps: patch.steps,
    tags: patch.tags,
    scriptIds: scripts?.ids,
  });
  const content = checked(merged);
  if (changedFields(current, content).length === 0) throw new RunbookError("That is the same as the current version");
  const draft = await prisma.runbookDraft.create({
    data: {
      teamId: origin.teamId,
      runbookId: current.id,
      baseVersion: current.version,
      ...content,
      rationale: patch.rationale.slice(0, RUNBOOK_LIMITS.rationale),
      proposedById: origin.userId,
      sessionId: origin.sessionId,
      channel: await sessionChannel(origin),
    },
  });
  await audit(origin, AuditAction.RUNBOOK_PROPOSED, current.id, {
    title: current.title,
    draftId: draft.id,
    sessionId: origin.sessionId,
    baseVersion: current.version,
  });
  return { draft, unknownScripts: scripts?.unknown ?? [] };
}

/** Claims a PROPOSED draft, so two reviewers cannot both decide it. */
async function claimDraft(actor: RunbookActor, draftId: string, status: RunbookDraftStatus, note: string | null) {
  const draft = await prisma.runbookDraft.findFirst({ where: { id: draftId, teamId: actor.teamId } });
  if (!draft) throw new RunbookError("Draft not found", "not_found");
  const { count } = await prisma.runbookDraft.updateMany({
    where: { id: draftId, teamId: actor.teamId, status: RunbookDraftStatus.PROPOSED },
    data: { status, reviewedById: actor.userId, reviewedAt: new Date(), reviewNote: note },
  });
  if (count === 0) throw new RunbookError("This draft was already decided", "conflict");
  return draft;
}

/**
 * Accepts a draft, optionally with the reviewer's edits. A new runbook starts
 * at version 1; an update must still be based on the current version.
 */
export async function acceptDraft(actor: RunbookActor, draftId: string, edits?: RunbookInput) {
  requireManager(actor);
  const pending = await prisma.runbookDraft.findFirst({
    where: { id: draftId, teamId: actor.teamId, status: RunbookDraftStatus.PROPOSED },
    include: { runbook: true },
  });
  if (!pending) throw new RunbookError("Draft not found or already decided", "not_found");
  if (pending.runbookId && !pending.runbook) throw new RunbookError("The runbook this draft changes was deleted", "conflict");

  const content = edits
    ? checked({ ...edits, scriptIds: await resolveScriptIds(actor.teamId, edits.scriptIds) })
    : checked(pending);
  const edited = edits ? changedFields(pending, content).length > 0 : false;

  if (pending.runbook) {
    const base = draftBaseCheck(pending.baseVersion, pending.runbook.version);
    if (!base.ok) throw new RunbookError(base.error, "conflict");
  }

  const draft = await claimDraft(actor, draftId, RunbookDraftStatus.ACCEPTED, edited ? "accepted with edits" : null);
  const meta = {
    source: "ai",
    authorId: draft.proposedById,
    reviewerId: actor.userId,
    sessionId: draft.sessionId,
    draftId: draft.id,
    changeNote: [draft.rationale, edited ? "(edited by the reviewer)" : ""].filter(Boolean).join(" ").slice(0, 600),
  };

  try {
    if (!pending.runbook) {
      const runbook = await prisma.runbook.create({
        data: {
          teamId: actor.teamId,
          ...content,
          version: 1,
          createdById: draft.proposedById,
          updatedById: actor.userId,
          versions: { create: { version: 1, ...content, ...meta } },
        },
      });
      await prisma.runbookDraft.update({ where: { id: draft.id }, data: { runbookId: runbook.id } });
      await audit(actor, AuditAction.RUNBOOK_ACCEPTED, runbook.id, { title: content.title, version: 1, draftId: draft.id, edited, new: true });
      return { runbookId: runbook.id, version: 1 };
    }
    const version = await bumpVersion(pending.runbook.id, pending.runbook.version, content, { ...meta, updatedById: actor.userId });
    await audit(actor, AuditAction.RUNBOOK_ACCEPTED, pending.runbook.id, { title: content.title, version, draftId: draft.id, edited });
    return { runbookId: pending.runbook.id, version };
  } catch (err) {
    // Put the draft back so it can be decided again.
    await prisma.runbookDraft.update({
      where: { id: draft.id },
      data: { status: RunbookDraftStatus.PROPOSED, reviewedById: null, reviewedAt: null, reviewNote: null },
    });
    throw err;
  }
}

export async function rejectDraft(actor: RunbookActor, draftId: string, note?: string) {
  requireManager(actor);
  const draft = await claimDraft(actor, draftId, RunbookDraftStatus.REJECTED, note?.trim().slice(0, 500) || null);
  await audit(actor, AuditAction.RUNBOOK_REJECTED, draft.runbookId ?? draft.id, { title: draft.title, draftId: draft.id });
}

// ── for the model ───────────────────────────────────────────────────────────

export async function searchRunbooksText(teamId: string, opts: { query?: string; tag?: string; limit: number }) {
  const rows = await prisma.runbook.findMany({
    where: searchWhere(teamId, opts.query, opts.tag),
    orderBy: { updatedAt: "desc" },
    take: opts.limit,
    select: { id: true, title: true, whenToUse: true, tags: true, version: true, updatedAt: true },
  });
  return rows;
}

export async function runbookText(teamId: string, id: string): Promise<{ title: string; text: string }> {
  const r = await prisma.runbook.findFirst({
    where: { id, teamId },
    include: { versions: { orderBy: { version: "desc" }, take: 1 } },
  });
  if (!r) throw new RunbookError(`No runbook "${id}" in this team. Use search_runbooks to find one.`, "not_found");
  const latest = r.versions[0];
  const [scripts, users] = await Promise.all([
    scriptNames(teamId, r.scriptIds),
    userLabels([latest?.authorId, latest?.reviewerId]),
  ]);
  const by = latest?.authorId ? users.get(latest.authorId) ?? "a former member" : "unknown";
  const provenance =
    latest?.source === "ai"
      ? `drafted by the assistant in ${by}'s session, accepted by ${latest.reviewerId ? users.get(latest.reviewerId) ?? "a former member" : "unknown"}`
      : `written by ${by}`;
  return {
    title: r.title,
    text: renderRunbook(r, {
      scripts: r.scriptIds.map((sid) => scripts.get(sid)).filter((x): x is string => Boolean(x)),
      provenance: `${provenance}, ${r.updatedAt.toISOString().slice(0, 10)}`,
    }),
  };
}
