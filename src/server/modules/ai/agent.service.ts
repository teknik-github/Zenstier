import "server-only";
import { AuditAction } from "@/generated/prisma/enums";
import { env, isAiConfigured } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import type { Permission } from "@/server/modules/teams/permissions";
import { buildDeviceRoster, buildHistoryContext, buildMetricsSnapshot } from "./context";
import { runAgentLoop, type LoopMessage } from "./loop";
import { buildMemoryBlocks } from "./memory.service";
import { buildPrompt, prepareHistory } from "./messages";
import { SYSTEM_PROMPT } from "./prompts";
import { MAX_PROPOSALS_PER_TURN, recordProposal, type ProposalView } from "./proposal.service";
import { AiError, callModel } from "./provider";
import { appendMessages, createSession, findOwnSession, loadHistory, titleFrom } from "./session.service";
import { effectiveModel, getAiSettings } from "./settings.service";
import { toolDefinitions, type ToolName } from "./tool-schemas";
import { availableTools, describeCall, executeTool, type AgentActor, type ToolContext } from "./tools";
import { recordUsage, remainingQuota } from "./usage.service";
import { aiLogAccessEnabled } from "@/server/modules/logs/logs.service";

export { AiError } from "./provider";
export type { AgentActor } from "./tools";

const log = logger.child({ module: "ai-agent" });

/**
 * The channel-agnostic agent entry point.
 *
 * The web console calls it from /api/ai/chat; a chat gateway, an alert hook
 * or a scheduled task can call it from the worker, with no browser involved:
 *
 *   const actor = await loadAgentActor(userId, teamId);
 *   const turn = await prepareAgentTurn({ actor, message, channel: "telegram" });
 *   for await (const event of streamAgentTurn(turn)) { ... }
 *
 * or, in one step, `for await (const e of runAgentTurn(input))`. Events are
 * plain data (text deltas, tool activity, proposals), so each channel renders
 * them its own way. Proposals are only records: running one is always a
 * separate human action through `runProposal`, behind `command:execute` and
 * the approval policy. There is no path from here to a device.
 */

export const MAX_MESSAGE_CHARS = 8000;

export interface AgentTurnInput {
  actor: AgentActor;
  /** Continue this session (must be the actor's own); omit to start one. */
  sessionId?: string | null;
  message: string;
  /** Public device ids in focus; re-resolved against the team. */
  deviceIds?: string[];
  /** "web", "telegram", "alert", ...; recorded on the session and usage. */
  channel?: string;
  /** Title for a new session; defaults to the start of the message. */
  title?: string;
  /** Tools withheld from this turn (neither offered nor callable). */
  excludeTools?: readonly ToolName[];
  signal?: AbortSignal;
}

export type AgentEvent =
  | { type: "session"; sessionId: string; title: string; created: boolean; model: string }
  | { type: "text"; delta: string }
  | { type: "tool_start"; id: string; name: string; summary: string }
  | { type: "tool_end"; id: string; name: string; ok: boolean; summary: string }
  | { type: "proposal"; proposal: ProposalView }
  | { type: "memory"; memory: { id: string; scope: string; status: string; content: string } }
  | { type: "notice"; message: string }
  | {
      type: "usage";
      model: string;
      promptTokens: number;
      completionTokens: number;
      cachedTokens: number;
      rounds: number;
      toolCalls: number;
    }
  | { type: "error"; message: string }
  | { type: "done"; text: string };

export interface PreparedTurn {
  input: AgentTurnInput & { channel: string };
  sessionId: string;
  title: string;
  created: boolean;
  model: string;
  deviceIds: string[];
  tokenBudget: number;
}

/**
 * Who the assistant acts for, read fresh from the membership. For callers
 * without a request context (the worker); the web route builds the same
 * shape from its TeamContext.
 */
export async function loadAgentActor(userId: string, teamId: string): Promise<AgentActor> {
  const membership = await prisma.teamMember.findFirst({
    where: { userId, teamId },
    select: { role: { select: { permissions: true } } },
  });
  if (!membership) throw new AiError("Not a member of this team", "forbidden");
  return { userId, teamId, permissions: new Set(membership.role.permissions as Permission[]) };
}

/**
 * Checks and setup that should fail before anything streams, so a caller can
 * answer with a proper status: permission, configuration, rate limit, quota,
 * session ownership. Creates the session when none was given.
 */
export async function prepareAgentTurn(raw: AgentTurnInput): Promise<PreparedTurn> {
  const input = { ...raw, channel: (raw.channel ?? "web").slice(0, 32) };
  const { actor } = input;
  const message = input.message.trim();
  if (!message) throw new AiError("Say something first", "invalid");
  if (message.length > MAX_MESSAGE_CHARS) throw new AiError(`Messages are limited to ${MAX_MESSAGE_CHARS} characters`, "invalid");
  if (!actor.permissions.has("ai:use")) throw new AiError("Your role does not allow using the assistant", "forbidden");
  if (!isAiConfigured) {
    throw new AiError(
      "No AI provider is configured. Set AI_BASE_URL and AI_API_KEY (and optionally AI_MODEL) in .env",
      "not_configured",
    );
  }

  // Model calls cost money and time; capped per member, on every channel.
  const wait = await consumeRateLimit(`ai:${actor.userId}`, env.AI_RATE_LIMIT_PER_HOUR, 60 * 60_000);
  if (wait > 0) throw new AiError("Too many AI requests; try again later", "rate_limited", wait);

  const settings = await getAiSettings(actor.teamId);
  const left = await remainingQuota(actor, settings.monthlyTokenQuota);
  if (left <= 0) {
    throw new AiError("This team has used its AI token quota for the month", "quota_exceeded");
  }

  let session: { id: string; title: string };
  let created = false;
  if (input.sessionId) {
    const own = await findOwnSession(actor, input.sessionId);
    if (!own) throw new AiError("Conversation not found", "not_found");
    session = own;
  } else {
    session = await createSession(actor, {
      title: input.title?.trim() || titleFrom(message),
      channel: input.channel,
      deviceIds: [],
      model: effectiveModel(settings),
    });
    created = true;
  }

  // Never trust ids from the caller to scope what the assistant sees.
  const owned = input.deviceIds?.length
    ? await prisma.device.findMany({
        where: { teamId: actor.teamId, deviceId: { in: input.deviceIds.slice(0, 100) } },
        select: { deviceId: true },
      })
    : [];

  const model = effectiveModel(settings);
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.AI_CONSULTED,
      targetType: "ai_session",
      targetId: session.id,
      metadata: {
        model,
        prompt: message.slice(0, 500),
        devices: owned.map((d) => d.deviceId),
        sessionId: session.id,
        channel: input.channel,
      },
    },
  });

  return {
    input: { ...input, message },
    sessionId: session.id,
    title: session.title,
    created,
    model,
    deviceIds: owned.map((d) => d.deviceId),
    tokenBudget: Math.min(env.AI_TURN_TOKEN_BUDGET, left),
  };
}

/** Commands from ```sh fences, for providers without tool calling. */
export function extractProposedCommands(markdown: string): string[] {
  const out: string[] = [];
  const fence = /```(?:sh|bash|shell)\n([\s\S]*?)```/g;
  let match: RegExpExecArray | null;
  while ((match = fence.exec(markdown)) !== null) {
    const body = match[1]?.trim();
    if (body) out.push(body);
  }
  return out;
}

/** Runs a prepared turn, yielding events as they happen. */
export async function* streamAgentTurn(turn: PreparedTurn): AsyncGenerator<AgentEvent> {
  const queue: AgentEvent[] = [];
  let wake: (() => void) | null = null;
  let finished = false;
  const push = (e: AgentEvent) => {
    queue.push(e);
    wake?.();
    wake = null;
  };

  const work = executeTurn(turn, push)
    .catch((err) => {
      const aborted = (err as Error)?.name === "AbortError" || turn.input.signal?.aborted;
      if (aborted) return;
      if ((err as Error)?.name === "TimeoutError") {
        push({ type: "error", message: "The assistant took too long to answer." });
        return;
      }
      if (!(err instanceof AiError)) log.error("ai turn failed", { error: String(err) });
      push({ type: "error", message: err instanceof AiError ? err.message : "The assistant failed." });
    })
    .finally(() => {
      finished = true;
      wake?.();
      wake = null;
    });

  while (true) {
    if (queue.length) {
      yield queue.shift()!;
      continue;
    }
    if (finished) break;
    await new Promise<void>((resolve) => (wake = resolve));
  }
  await work;
}

/** Prepare and stream in one call; preparation errors are thrown on the first step. */
export async function* runAgentTurn(input: AgentTurnInput): AsyncGenerator<AgentEvent> {
  const turn = await prepareAgentTurn(input);
  yield* streamAgentTurn(turn);
}

async function executeTurn(turn: PreparedTurn, emit: (e: AgentEvent) => void): Promise<void> {
  const { actor, channel, signal } = turn.input;
  const { sessionId, model } = turn;
  emit({ type: "session", sessionId, title: turn.title, created: turn.created, model });

  const excluded = new Set(turn.input.excludeTools ?? []);
  // read_logs reaches a device, so it also needs the team's switch.
  if (!(await aiLogAccessEnabled(actor.teamId))) excluded.add("read_logs");
  const toolNames = env.AI_TOOLS === "off" ? [] : availableTools(actor).filter((n) => !excluded.has(n));
  const toolDefs = toolDefinitions(toolNames);
  const toolsOn = toolDefs.length > 0;

  const [history, memory, roster, metrics, recent] = await Promise.all([
    loadHistory(sessionId),
    buildMemoryBlocks(actor.teamId, actor.userId),
    buildDeviceRoster(actor.teamId, turn.deviceIds),
    buildMetricsSnapshot(actor.teamId, turn.deviceIds),
    // Recent output is command history: only for members who may read it.
    actor.permissions.has("command:read") ? buildHistoryContext(actor.teamId, turn.deviceIds) : Promise.resolve(""),
  ]);

  const { prefix, suffix } = buildPrompt({
    system: SYSTEM_PROMPT,
    teamMemory: memory.team,
    roster,
    userMemory: memory.user,
    history: prepareHistory(history.messages, toolsOn),
    userMessage: turn.input.message,
    live: [metrics, recent].filter(Boolean).join("\n\n"),
  });

  const deadlineSignal = AbortSignal.timeout(env.AI_TURN_TIMEOUT_SEC * 1000 + 5_000);
  const callSignal = signal ? AbortSignal.any([signal, deadlineSignal]) : deadlineSignal;
  const deadline = Date.now() + env.AI_TURN_TIMEOUT_SEC * 1000;

  const proposals: ProposalView[] = [];
  const toolCtx: ToolContext = {
    actor,
    sessionId,
    allowedTools: new Set(toolNames),
    channel,
    proposalsThisTurn: 0,
    runbookDraftsThisTurn: 0,
    onProposal: (p) => {
      proposals.push(p);
      emit({ type: "proposal", proposal: p });
    },
    onMemory: (m) => emit({ type: "memory", memory: m }),
  };

  // Device log content is never stored: read_logs results reach the model
  // for this turn only, and the session keeps a placeholder.
  const unstoredToolCalls = new Set<string>();
  let historyWithoutTools = false;
  const result = await runAgentLoop(prefix, suffix, {
    callModel: (messages, options) => {
      // After a fallback the stored tool traffic must go too.
      if (!options.tools && toolsOn && !historyWithoutTools) {
        historyWithoutTools = true;
      }
      const sent = !options.tools && toolsOn ? stripToolTraffic(messages) : messages;
      return callModel(model, sent, { ...options, toolDefs, signal: callSignal });
    },
    executeTool: (call) => {
      if (call.name === "read_logs") unstoredToolCalls.add(call.id);
      return executeTool(toolCtx, call);
    },
    describeCall,
    emit: (e) => {
      if (e.type === "round") {
        void recordUsage({
          teamId: actor.teamId,
          userId: actor.userId,
          sessionId,
          channel,
          model,
          usage: e.usage,
          latencyMs: e.latencyMs,
          toolCalls: e.toolCalls,
          ok: e.ok,
        });
        return;
      }
      emit(e);
    },
    now: Date.now,
  }, {
    maxRounds: env.AI_MAX_TOOL_ROUNDS,
    deadline,
    tokenBudget: turn.tokenBudget,
    tools: toolsOn,
  });

  // Without tool calling, proposals come from ```sh fences in the answer.
  if (!result.toolsUsed || !toolsOn) {
    for (const command of extractProposedCommands(result.text).slice(0, MAX_PROPOSALS_PER_TURN)) {
      if (command.length > 4000) continue;
      const p = await recordProposal({
        teamId: actor.teamId,
        userId: actor.userId,
        sessionId,
        command,
        rationale: "",
        deviceIds: turn.deviceIds,
      });
      proposals.push(p);
      emit({ type: "proposal", proposal: p });
    }
  }

  const userMessage: LoopMessage = { role: "user", content: turn.input.message };
  const stored = (historyWithoutTools ? stripToolTraffic(result.messages) : result.messages).map((m) =>
    m.role === "tool" && unstoredToolCalls.has(m.tool_call_id)
      ? { ...m, content: "[read_logs result not stored: device log content is never kept. Call read_logs again if it is needed.]" }
      : m,
  );
  await appendMessages(sessionId, history.nextSeq, [userMessage, ...stored], { deviceIds: turn.deviceIds, model });

  emit({
    type: "usage",
    model,
    promptTokens: result.usage.promptTokens,
    completionTokens: result.usage.completionTokens,
    cachedTokens: result.usage.cachedTokens,
    rounds: result.rounds,
    toolCalls: result.toolCalls,
  });
  log.info("ai turn", {
    sessionId,
    channel,
    model,
    rounds: result.rounds,
    toolCalls: result.toolCalls,
    proposals: proposals.length,
    stop: result.stopReason,
    promptTokens: result.usage.promptTokens,
    cachedTokens: result.usage.cachedTokens,
  });
  emit({ type: "done", text: result.text });
}

function stripToolTraffic(messages: LoopMessage[]): LoopMessage[] {
  return messages.flatMap((m): LoopMessage[] => {
    if (m.role === "tool") return [];
    if (m.role === "assistant" && m.tool_calls) return m.content ? [{ role: "assistant", content: m.content }] : [];
    return [m];
  });
}
