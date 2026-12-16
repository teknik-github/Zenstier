import "server-only";
import type { Prisma } from "@/generated/prisma/client";
import { AiMemoryScope, AiMemoryStatus, AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import type { Permission } from "@/server/modules/teams/permissions";
import { memoryBlock, type MemoryNote } from "./messages";
import { AiError } from "./provider";

/**
 * Persistent notes the assistant is given in every conversation: team memory
 * (facts about the fleet, conventions) and each member's own memory
 * (preferences). Like MEMORY.md / USER.md in agent CLIs, but team-scoped,
 * attributed and audited.
 *
 * Memory is treated as data, never as instructions: whatever the model read
 * (device output included) could have talked it into saving something. So
 * notes the model saves for the team wait as PROPOSED until a member holding
 * `ai:manage_memory` accepts them, every note records who wrote it, when and
 * from which session, and the prompt wraps them as untrusted data.
 */

export const MAX_MEMORY_CHARS = 500;
export const MAX_TEAM_NOTES = 50;
export const MAX_USER_NOTES = 30;

export interface MemoryActor {
  userId: string;
  teamId: string;
  permissions: ReadonlySet<Permission>;
}

const select = {
  id: true,
  scope: true,
  status: true,
  content: true,
  source: true,
  sessionId: true,
  createdAt: true,
  updatedAt: true,
  createdBy: { select: { email: true, name: true } },
} as const;

export type MemoryRow = Awaited<ReturnType<typeof listMemory>>[number];

/** Team notes (active and proposed) and the member's own notes. */
export async function listMemory(teamId: string, userId: string) {
  return prisma.aiMemory.findMany({
    where: {
      teamId,
      OR: [{ scope: AiMemoryScope.TEAM }, { scope: AiMemoryScope.USER, userId }],
    },
    orderBy: [{ scope: "asc" }, { createdAt: "asc" }],
    select,
  });
}

function clean(content: string): string {
  const text = content.replace(/\s+/g, " ").trim();
  if (text.length < 3) throw new AiError("A memory note needs at least 3 characters", "invalid");
  if (text.length > MAX_MEMORY_CHARS) {
    throw new AiError(`A memory note can be at most ${MAX_MEMORY_CHARS} characters`, "invalid");
  }
  return text;
}

function canEditTeam(actor: MemoryActor): boolean {
  return actor.permissions.has("ai:manage_memory");
}

async function audit(
  actor: MemoryActor,
  action: AuditAction,
  memoryId: string,
  metadata: Prisma.InputJsonObject,
) {
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action,
      targetType: "ai_memory",
      targetId: memoryId,
      metadata,
    },
  });
}

/**
 * Adds a note. `source: "ai"` is the `remember` tool: user notes go live (they
 * only affect the member), team notes wait for acceptance. A person adding a
 * team note needs `ai:manage_memory`.
 */
export async function addMemory(
  actor: MemoryActor,
  input: { scope: "team" | "user"; content: string; source: "user" | "ai"; sessionId?: string | null },
) {
  const content = clean(input.content);
  const team = input.scope === "team";
  if (team && input.source === "user" && !canEditTeam(actor)) {
    throw new AiError("Your role cannot edit team memory", "forbidden");
  }

  const scopeWhere = team
    ? { teamId: actor.teamId, scope: AiMemoryScope.TEAM }
    : { teamId: actor.teamId, scope: AiMemoryScope.USER, userId: actor.userId };

  const duplicate = await prisma.aiMemory.findFirst({
    where: { ...scopeWhere, content: { equals: content, mode: "insensitive" } },
    select,
  });
  if (duplicate) return { memory: duplicate, created: false };

  const count = await prisma.aiMemory.count({ where: scopeWhere });
  const cap = team ? MAX_TEAM_NOTES : MAX_USER_NOTES;
  if (count >= cap) {
    throw new AiError(`${team ? "Team" : "Your"} memory is full (${cap} notes). Delete some first.`, "invalid");
  }

  const status =
    team && input.source === "ai" ? AiMemoryStatus.PROPOSED : AiMemoryStatus.ACTIVE;
  const memory = await prisma.aiMemory.create({
    data: {
      teamId: actor.teamId,
      scope: team ? AiMemoryScope.TEAM : AiMemoryScope.USER,
      userId: team ? null : actor.userId,
      content,
      status,
      source: input.source,
      createdById: actor.userId,
      sessionId: input.sessionId ?? null,
    },
    select,
  });
  await audit(actor, AuditAction.AI_MEMORY_CREATED, memory.id, {
    scope: memory.scope,
    status,
    source: input.source,
    content,
    ...(input.sessionId ? { sessionId: input.sessionId } : {}),
  });
  return { memory, created: true };
}

/** Loads a note the actor may change, or throws. */
async function editable(actor: MemoryActor, id: string) {
  const row = await prisma.aiMemory.findFirst({
    where: { id, teamId: actor.teamId },
    select: { id: true, scope: true, userId: true, content: true, status: true },
  });
  // Another member's private note is invisible, not forbidden.
  if (!row || (row.scope === AiMemoryScope.USER && row.userId !== actor.userId)) {
    throw new AiError("Memory note not found", "not_found");
  }
  if (row.scope === AiMemoryScope.TEAM && !canEditTeam(actor)) {
    throw new AiError("Your role cannot edit team memory", "forbidden");
  }
  return row;
}

export async function updateMemory(actor: MemoryActor, id: string, content: string) {
  const row = await editable(actor, id);
  const next = clean(content);
  // Editing a proposed note is reviewing it, so it goes live.
  const memory = await prisma.aiMemory.update({
    where: { id: row.id },
    data: { content: next, status: AiMemoryStatus.ACTIVE },
    select,
  });
  await audit(actor, AuditAction.AI_MEMORY_UPDATED, row.id, {
    scope: row.scope,
    before: row.content,
    content: next,
    ...(row.status === AiMemoryStatus.PROPOSED ? { accepted: true } : {}),
  });
  return memory;
}

export async function acceptMemory(actor: MemoryActor, id: string) {
  const row = await editable(actor, id);
  if (row.status === AiMemoryStatus.ACTIVE) return;
  await prisma.aiMemory.update({ where: { id: row.id }, data: { status: AiMemoryStatus.ACTIVE } });
  await audit(actor, AuditAction.AI_MEMORY_UPDATED, row.id, {
    scope: row.scope,
    content: row.content,
    accepted: true,
  });
}

export async function deleteMemory(actor: MemoryActor, id: string) {
  const row = await editable(actor, id);
  await prisma.aiMemory.delete({ where: { id: row.id } });
  await audit(actor, AuditAction.AI_MEMORY_DELETED, row.id, {
    scope: row.scope,
    content: row.content,
    ...(row.status === AiMemoryStatus.PROPOSED ? { rejected: true } : {}),
  });
}

function attribution(row: {
  source: string;
  createdAt: Date;
  sessionId: string | null;
  createdBy: { email: string } | null;
}): string {
  const who = row.createdBy?.email ?? "a former member";
  const when = row.createdAt.toISOString().slice(0, 10);
  return row.source === "ai" ? `saved by the assistant for ${who}, ${when}` : `${who}, ${when}`;
}

/**
 * The two memory blocks for the prompt. Only ACTIVE notes; oldest first, so
 * adding a note appends to the block instead of reshuffling it.
 */
export async function buildMemoryBlocks(
  teamId: string,
  userId: string,
): Promise<{ team: string; user: string }> {
  const rows = await prisma.aiMemory.findMany({
    where: {
      teamId,
      status: AiMemoryStatus.ACTIVE,
      OR: [{ scope: AiMemoryScope.TEAM }, { scope: AiMemoryScope.USER, userId }],
    },
    orderBy: { createdAt: "asc" },
    select,
  });
  const toNote = (r: (typeof rows)[number]): MemoryNote => ({ content: r.content, attribution: attribution(r) });
  return {
    team: memoryBlock("Team memory", rows.filter((r) => r.scope === AiMemoryScope.TEAM).map(toNote)),
    user: memoryBlock("This operator's memory", rows.filter((r) => r.scope === AiMemoryScope.USER).map(toNote)),
  };
}
