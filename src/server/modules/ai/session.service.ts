import "server-only";
import type { Prisma } from "@/generated/prisma/client";
import { AiMessageRole } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import type { LoopMessage, LoopToolCall } from "./loop";
import { toProposalView } from "./proposal.service";
import { AiError } from "./provider";

const log = logger.child({ module: "ai-sessions" });

/**
 * Conversations, like `hermes sessions`: persisted per member per team, with
 * list, search, rename, delete and export. A session is private to the member
 * who started it; every query here is scoped by both team and user, so
 * another member's session id behaves exactly like a missing one.
 */

/** Stored tool results are cut to this; the model saw the full (bounded) text. */
export const STORED_TOOL_RESULT_CHARS = 2000;
/** Messages replayed into the prompt. Generous: trimming shifts the cached prefix. */
export const HISTORY_MESSAGES = 80;

export interface SessionOwner {
  userId: string;
  teamId: string;
}

export function titleFrom(message: string): string {
  const line = message.replace(/\s+/g, " ").trim();
  return line.length > 60 ? `${line.slice(0, 57)}…` : line || "New conversation";
}

export async function createSession(owner: SessionOwner, input: { title: string; channel: string; deviceIds: string[]; model: string }) {
  return prisma.aiSession.create({
    data: {
      teamId: owner.teamId,
      userId: owner.userId,
      title: input.title.slice(0, 120),
      channel: input.channel.slice(0, 32),
      deviceIds: input.deviceIds.slice(0, 100),
      model: input.model,
    },
    select: { id: true, title: true },
  });
}

/** The session if the owner may use it, else null. */
export function findOwnSession(owner: SessionOwner, sessionId: string) {
  return prisma.aiSession.findFirst({
    where: { id: sessionId, teamId: owner.teamId, userId: owner.userId },
    select: { id: true, title: true, deviceIds: true, channel: true, createdAt: true, lastMessageAt: true },
  });
}

async function ownOrThrow(owner: SessionOwner, sessionId: string) {
  const s = await findOwnSession(owner, sessionId);
  if (!s) throw new AiError("Conversation not found", "not_found");
  return s;
}

export async function listSessions(owner: SessionOwner, opts: { query?: string; limit?: number } = {}) {
  const query = opts.query?.trim().slice(0, 100);
  const where: Prisma.AiSessionWhereInput = {
    teamId: owner.teamId,
    userId: owner.userId,
    ...(query
      ? {
          OR: [
            { title: { contains: query, mode: "insensitive" } },
            {
              messages: {
                some: {
                  role: { in: [AiMessageRole.USER, AiMessageRole.ASSISTANT] },
                  content: { contains: query, mode: "insensitive" },
                },
              },
            },
          ],
        }
      : {}),
  };
  const rows = await prisma.aiSession.findMany({
    where,
    orderBy: { lastMessageAt: "desc" },
    take: Math.min(opts.limit ?? 50, 200),
    select: {
      id: true,
      title: true,
      channel: true,
      lastMessageAt: true,
      createdAt: true,
      _count: { select: { messages: true } },
    },
  });
  return rows.map((r) => ({
    id: r.id,
    title: r.title,
    channel: r.channel,
    lastMessageAt: r.lastMessageAt.toISOString(),
    createdAt: r.createdAt.toISOString(),
    messages: r._count.messages,
  }));
}

export type SessionListItem = Awaited<ReturnType<typeof listSessions>>[number];

export async function renameSession(owner: SessionOwner, sessionId: string, title: string) {
  await ownOrThrow(owner, sessionId);
  const clean = title.replace(/\s+/g, " ").trim().slice(0, 120);
  if (!clean) throw new AiError("A title cannot be empty", "invalid");
  await prisma.aiSession.update({ where: { id: sessionId }, data: { title: clean } });
}

export async function deleteSession(owner: SessionOwner, sessionId: string) {
  // Conditional delete: scoped by owner, so a foreign id deletes nothing.
  const { count } = await prisma.aiSession.deleteMany({
    where: { id: sessionId, teamId: owner.teamId, userId: owner.userId },
  });
  if (count === 0) throw new AiError("Conversation not found", "not_found");
}

/** Full transcript for the console and for export. */
export async function getSessionDetail(owner: SessionOwner, sessionId: string) {
  const session = await ownOrThrow(owner, sessionId);
  const [messages, proposals] = await Promise.all([
    prisma.aiMessage.findMany({
      where: { sessionId },
      orderBy: { seq: "asc" },
      take: 2000,
      select: { seq: true, role: true, content: true, toolCalls: true, toolCallId: true, toolName: true, createdAt: true },
    }),
    prisma.aiProposal.findMany({ where: { sessionId }, orderBy: { createdAt: "asc" } }),
  ]);
  return {
    session: {
      id: session.id,
      title: session.title,
      channel: session.channel,
      deviceIds: session.deviceIds,
      createdAt: session.createdAt.toISOString(),
      lastMessageAt: session.lastMessageAt.toISOString(),
    },
    messages: messages.map((m) => ({
      seq: m.seq,
      role: m.role,
      content: m.content,
      toolCalls: parseStoredCalls(m.toolCalls),
      toolCallId: m.toolCallId,
      toolName: m.toolName,
      createdAt: m.createdAt.toISOString(),
    })),
    proposals: proposals.map(toProposalView),
  };
}

export type SessionDetail = Awaited<ReturnType<typeof getSessionDetail>>;

function parseStoredCalls(value: unknown): { id: string; name: string; arguments: string }[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((c): c is Record<string, unknown> => Boolean(c) && typeof c === "object")
    .map((c) => ({
      id: String(c.id ?? ""),
      name: String(c.name ?? ""),
      arguments: typeof c.arguments === "string" ? c.arguments : "{}",
    }))
    .filter((c) => c.id && c.name);
}

/** The stored conversation as model messages, for the next prompt. */
export async function loadHistory(sessionId: string): Promise<{ messages: LoopMessage[]; nextSeq: number }> {
  const rows = await prisma.aiMessage.findMany({
    where: { sessionId },
    orderBy: { seq: "desc" },
    take: HISTORY_MESSAGES,
    select: { seq: true, role: true, content: true, toolCalls: true, toolCallId: true },
  });
  rows.reverse();
  const messages: LoopMessage[] = rows.map((r): LoopMessage => {
    if (r.role === AiMessageRole.USER) return { role: "user", content: r.content };
    if (r.role === AiMessageRole.TOOL) return { role: "tool", content: r.content, tool_call_id: r.toolCallId ?? "" };
    const calls = parseStoredCalls(r.toolCalls);
    return calls.length
      ? {
          role: "assistant",
          content: r.content || null,
          tool_calls: calls.map((c): LoopToolCall => ({ id: c.id, type: "function", function: { name: c.name, arguments: c.arguments } })),
        }
      : { role: "assistant", content: r.content };
  });
  const nextSeq = (rows.at(-1)?.seq ?? -1) + 1;
  return { messages, nextSeq };
}

/**
 * Appends this turn's messages in one transaction. The unique (session, seq)
 * index makes a concurrent turn on the same session fail instead of
 * interleaving.
 */
export async function appendMessages(
  sessionId: string,
  startSeq: number,
  messages: LoopMessage[],
  meta: { deviceIds: string[]; model: string },
): Promise<void> {
  const toolNames = new Map<string, string>();
  for (const m of messages) {
    if (m.role === "assistant" && m.tool_calls) for (const c of m.tool_calls) toolNames.set(c.id, c.function.name);
  }
  const data = messages.map((m, i) => {
    const base = { sessionId, seq: startSeq + i };
    switch (m.role) {
      case "user":
        return { ...base, role: AiMessageRole.USER, content: m.content };
      case "tool":
        return {
          ...base,
          role: AiMessageRole.TOOL,
          content:
            m.content.length > STORED_TOOL_RESULT_CHARS
              ? `${m.content.slice(0, STORED_TOOL_RESULT_CHARS)}\n…[stored copy truncated]`
              : m.content,
          toolCallId: m.tool_call_id,
          toolName: toolNames.get(m.tool_call_id) ?? null,
        };
      case "assistant":
        return {
          ...base,
          role: AiMessageRole.ASSISTANT,
          content: m.content ?? "",
          toolCalls: m.tool_calls?.length
            ? m.tool_calls.map((c) => ({ id: c.id, name: c.function.name, arguments: c.function.arguments.slice(0, 4000) }))
            : undefined,
        };
      default:
        throw new Error("system messages are never stored");
    }
  });
  await prisma.$transaction([
    prisma.aiMessage.createMany({ data }),
    prisma.aiSession.update({
      where: { id: sessionId },
      data: { lastMessageAt: new Date(), deviceIds: meta.deviceIds.slice(0, 100), model: meta.model },
    }),
  ]);
}

/** Markdown export: readable, with tool activity summarised. */
export function sessionToMarkdown(detail: SessionDetail): string {
  const out: string[] = [
    `# ${detail.session.title}`,
    "",
    `- Started: ${detail.session.createdAt}`,
    `- Last message: ${detail.session.lastMessageAt}`,
    `- Channel: ${detail.session.channel}`,
    "",
  ];
  for (const m of detail.messages) {
    if (m.role === "USER") out.push(`## Operator (${m.createdAt})`, "", m.content, "");
    else if (m.role === "ASSISTANT") {
      if (m.content) out.push(`## Assistant (${m.createdAt})`, "", m.content, "");
      for (const c of m.toolCalls) out.push(`> tool call: \`${c.name}\` ${c.arguments}`, "");
    } else {
      out.push(`<details><summary>tool result: ${m.toolName ?? "tool"}</summary>`, "", "```", m.content.replace(/```/g, "ˋˋˋ"), "```", "</details>", "");
    }
  }
  if (detail.proposals.length) {
    out.push("## Proposed commands", "");
    for (const p of detail.proposals) {
      out.push(`- \`${p.command.replace(/`/g, "ˋ")}\` (${p.status.toLowerCase()}, ${p.createdAt})${p.rationale ? ` — ${p.rationale}` : ""}`);
    }
    out.push("");
  }
  return out.join("\n");
}

/** Deletes sessions untouched for longer than each team's retention. */
export async function pruneExpiredSessions(now = new Date()): Promise<number> {
  const teams = await prisma.team.findMany({
    where: { aiSessionRetentionDays: { not: null } },
    select: { id: true, aiSessionRetentionDays: true },
  });
  let removed = 0;
  for (const t of teams) {
    const cutoff = new Date(now.getTime() - (t.aiSessionRetentionDays ?? 0) * 86_400_000);
    const { count } = await prisma.aiSession.deleteMany({
      where: { teamId: t.id, lastMessageAt: { lt: cutoff } },
    });
    removed += count;
  }
  if (removed) log.info("expired ai sessions removed", { removed });
  return removed;
}
