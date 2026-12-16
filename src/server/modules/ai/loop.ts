/**
 * The agent loop: ask the model, run the read-only tools it asks for, feed
 * the results back, repeat until it answers or a limit is hit.
 *
 * Pure: the model call and the tool executor are injected, so the limits can
 * be unit-tested without a provider or a database (see loop.test.mjs). The
 * server wiring is in agent.service.ts.
 *
 * Nothing here can reach a device. The executor only ever runs tools from the
 * read-only registry; `propose_command` records a suggestion for a human.
 */
import type { ToolCall, Usage } from "./stream";

export interface LoopToolCall {
  id: string;
  type: "function";
  function: { name: string; arguments: string };
}

export type LoopMessage =
  | { role: "system"; content: string }
  | { role: "user"; content: string }
  | { role: "assistant"; content: string | null; tool_calls?: LoopToolCall[] }
  | { role: "tool"; content: string; tool_call_id: string };

export interface ModelRound {
  text: string;
  toolCalls: ToolCall[];
  usage: Usage | null;
  finishReason: string | null;
}

export interface CallOptions {
  /** Offer the tools at all. */
  tools: boolean;
  /** "none" forbids calls on the last round, so the model has to answer. */
  toolChoice: "auto" | "none";
  onText: (delta: string) => void;
}

export interface ToolResult {
  /** What the model reads. Already bounded and wrapped by the tool layer. */
  content: string;
  /** One line for the UI, never raw tool output. */
  summary: string;
  ok: boolean;
}

export type LoopEvent =
  | { type: "text"; delta: string }
  | { type: "tool_start"; id: string; name: string; summary: string }
  | { type: "tool_end"; id: string; name: string; ok: boolean; summary: string }
  | { type: "round"; round: number; usage: Usage | null; toolCalls: number; latencyMs: number; ok: boolean }
  | { type: "notice"; message: string };

export interface LoopDeps {
  callModel(messages: LoopMessage[], options: CallOptions): Promise<ModelRound>;
  executeTool(call: ToolCall): Promise<ToolResult>;
  /** One-line description of a call before it runs, e.g. "get_device web-01". */
  describeCall(call: ToolCall): string;
  emit(event: LoopEvent): void;
  now(): number;
}

export interface LoopLimits {
  /** Model requests per turn, counting the final answer. */
  maxRounds: number;
  /** Absolute time (deps.now()) after which no new round or tool starts. */
  deadline: number;
  /** Prompt + completion tokens summed over the rounds of this turn. */
  tokenBudget: number;
  /** Offer tools at all (false when the provider or settings rule them out). */
  tools: boolean;
}

export type StopReason = "answered" | "max_rounds" | "deadline" | "budget" | "aborted";

export interface LoopResult {
  /** Assistant and tool messages produced this turn, in order. */
  messages: LoopMessage[];
  /** The final assistant text shown to the user. */
  text: string;
  rounds: number;
  toolCalls: number;
  usage: Usage;
  stopReason: StopReason;
  /** False when tools were dropped mid-turn because the provider refused them. */
  toolsUsed: boolean;
}

/** Thrown by callModel when the provider rejects the `tools` parameter. */
export class ToolsUnsupportedError extends Error {
  readonly code = "tools_unsupported";
  constructor(message = "The provider does not support tool calling") {
    super(message);
    this.name = "ToolsUnsupportedError";
  }
}

function isToolsUnsupported(err: unknown): boolean {
  return Boolean(err && typeof err === "object" && (err as { code?: unknown }).code === "tools_unsupported");
}

/**
 * Runs one turn.
 *
 * `prefix` is everything before this turn's model output (system blocks,
 * memory, roster, history and the new user message); `suffix` goes after
 * this turn's messages on every request (the live context). The prompt-cache
 * reasoning for that split is in agent.service.ts.
 */
export async function runAgentLoop(
  prefix: LoopMessage[],
  suffix: LoopMessage[],
  deps: LoopDeps,
  limits: LoopLimits,
): Promise<LoopResult> {
  const produced: LoopMessage[] = [];
  const total: Usage = { promptTokens: 0, completionTokens: 0, cachedTokens: 0 };
  let tools = limits.tools;
  let toolCallCount = 0;
  let rounds = 0;
  let text = "";
  let stopReason: StopReason = "answered";

  const spent = () => total.promptTokens + total.completionTokens;

  while (true) {
    if (deps.now() >= limits.deadline) {
      stopReason = "deadline";
      break;
    }
    rounds += 1;
    // The last allowed round, or a nearly spent budget, must produce an answer.
    const finalRound = rounds >= limits.maxRounds || spent() >= limits.tokenBudget * 0.9;
    const options: CallOptions = {
      tools,
      toolChoice: finalRound ? "none" : "auto",
      onText: (delta) => deps.emit({ type: "text", delta }),
    };

    const started = deps.now();
    let round: ModelRound;
    try {
      round = await deps.callModel([...prefix, ...produced, ...suffix], options);
    } catch (err) {
      if (tools && isToolsUnsupported(err)) {
        // Fall back to plain chat for the rest of the turn.
        tools = false;
        rounds -= 1;
        deps.emit({
          type: "notice",
          message: "The model provider does not support tools; answering without them.",
        });
        continue;
      }
      deps.emit({ type: "round", round: rounds, usage: null, toolCalls: 0, latencyMs: deps.now() - started, ok: false });
      throw err;
    }

    if (round.usage) {
      total.promptTokens += round.usage.promptTokens;
      total.completionTokens += round.usage.completionTokens;
      total.cachedTokens += round.usage.cachedTokens;
    }
    // A model that ignores tool_choice "none" still gets no tools run.
    const calls = tools && !finalRound ? round.toolCalls : [];
    deps.emit({
      type: "round",
      round: rounds,
      usage: round.usage,
      toolCalls: calls.length,
      latencyMs: deps.now() - started,
      ok: true,
    });

    if (calls.length === 0) {
      text = round.text;
      produced.push({ role: "assistant", content: round.text });
      if (finalRound && round.toolCalls.length > 0) {
        stopReason = rounds >= limits.maxRounds ? "max_rounds" : "budget";
      }
      break;
    }

    produced.push({
      role: "assistant",
      content: round.text || null,
      tool_calls: calls.map((c) => ({
        id: c.id,
        type: "function",
        function: { name: c.name, arguments: c.arguments },
      })),
    });

    for (const call of calls) {
      toolCallCount += 1;
      // Every requested call gets an answer, or the provider rejects the
      // next request; past the deadline the answer is a refusal.
      if (deps.now() >= limits.deadline) {
        produced.push({ role: "tool", tool_call_id: call.id, content: "Not run: the time limit for this turn was reached." });
        continue;
      }
      deps.emit({ type: "tool_start", id: call.id, name: call.name, summary: deps.describeCall(call) });
      let result: ToolResult;
      try {
        result = await deps.executeTool(call);
      } catch (err) {
        result = { ok: false, summary: "failed", content: `Tool error: ${String((err as Error)?.message ?? err).slice(0, 300)}` };
      }
      deps.emit({ type: "tool_end", id: call.id, name: call.name, ok: result.ok, summary: result.summary });
      produced.push({ role: "tool", tool_call_id: call.id, content: result.content });
    }

    if (spent() >= limits.tokenBudget) {
      stopReason = "budget";
      break;
    }
  }

  if (stopReason === "deadline" || stopReason === "budget" || stopReason === "max_rounds") {
    const why =
      stopReason === "deadline"
        ? "the time limit for one message"
        : stopReason === "budget"
          ? "the token budget for one message"
          : "the maximum number of tool rounds";
    deps.emit({ type: "notice", message: `Stopped at ${why}. Ask again to continue.` });
    // The turn must end on a non-empty assistant message so the stored
    // history stays valid for the next request.
    const last = produced.at(-1);
    if (!last || last.role !== "assistant" || last.tool_calls?.length || !last.content) {
      const note = `(Stopped at ${why} before answering.)`;
      if (last && last.role === "assistant" && !last.tool_calls?.length) last.content = note;
      else produced.push({ role: "assistant", content: note });
      text = note;
    }
  }

  return { messages: produced, text, rounds, toolCalls: toolCallCount, usage: total, stopReason, toolsUsed: tools };
}
