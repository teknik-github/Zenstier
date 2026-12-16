/**
 * Parsing of OpenAI-compatible streaming chat completions, tool-call deltas
 * included.
 *
 * Pure and dependency-free so it can be unit-tested with
 * `node --experimental-strip-types` (see stream.test.mjs). Providers differ in
 * the details, and every difference below has been seen in the wild:
 *
 *  - SSE frames split across network chunks, and `\r\n` line endings.
 *  - Tool calls streamed as fragments keyed by `index`, with the id and name
 *    on the first fragment only (OpenAI, DeepSeek), or sent whole in one chunk
 *    (Ollama, vLLM), or without an `index` at all.
 *  - Usage on the final chunk under different names for cached tokens
 *    (`prompt_cache_hit_tokens` on DeepSeek, `prompt_tokens_details` on OpenAI).
 */

export interface ToolCall {
  id: string;
  name: string;
  /** Raw JSON text, as the model produced it. Validated by the tool layer. */
  arguments: string;
}

export interface Usage {
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
}

/** A tool call larger than this is cut off; its JSON will then fail to parse. */
export const MAX_TOOL_ARGUMENT_CHARS = 16_000;
/** Tool calls beyond this many in one round are dropped. */
export const MAX_TOOL_CALLS_PER_ROUND = 8;

/**
 * Splits a byte stream (decoded to text) into SSE `data:` payloads.
 * `[DONE]` and comments are dropped.
 */
export class SseDecoder {
  private buffer = "";

  push(text: string): string[] {
    this.buffer += text.replace(/\r\n/g, "\n");
    const out: string[] = [];
    let boundary: number;
    while ((boundary = this.buffer.indexOf("\n\n")) !== -1) {
      const frame = this.buffer.slice(0, boundary);
      this.buffer = this.buffer.slice(boundary + 2);
      const data = dataOf(frame);
      if (data !== null) out.push(data);
    }
    return out;
  }

  /** Whatever is left when the stream ends without a trailing blank line. */
  flush(): string[] {
    const rest = this.buffer;
    this.buffer = "";
    const data = dataOf(rest);
    return data === null ? [] : [data];
  }
}

function dataOf(frame: string): string | null {
  const parts: string[] = [];
  for (const line of frame.split("\n")) {
    if (!line.startsWith("data:")) continue;
    parts.push(line.slice(5).replace(/^ /, ""));
  }
  if (parts.length === 0) return null;
  const data = parts.join("\n").trim();
  if (!data || data === "[DONE]") return null;
  return data;
}

function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0;
}

/** Usage from any of the shapes providers send, or null when absent. */
export function normaliseUsage(raw: unknown): Usage | null {
  if (!raw || typeof raw !== "object") return null;
  const u = raw as Record<string, unknown>;
  const details = (u.prompt_tokens_details ?? {}) as Record<string, unknown>;
  const promptTokens = num(u.prompt_tokens ?? u.input_tokens);
  const completionTokens = num(u.completion_tokens ?? u.output_tokens);
  const cachedTokens = Math.min(
    promptTokens,
    num(u.prompt_cache_hit_tokens) || num(details.cached_tokens) || num(u.cached_tokens),
  );
  return { promptTokens, completionTokens, cachedTokens };
}

export type StreamEvent = { type: "text"; delta: string };

interface PendingCall {
  id: string;
  name: string;
  arguments: string;
}

/**
 * Folds parsed chunks into one assistant turn: the text, the tool calls, the
 * usage and the finish reason. `apply` returns the text deltas to stream on.
 */
export class TurnAccumulator {
  private textParts: string[] = [];
  private calls = new Map<number, PendingCall>();
  private order: number[] = [];
  usage: Usage | null = null;
  finishReason: string | null = null;

  apply(chunk: unknown): StreamEvent[] {
    if (!chunk || typeof chunk !== "object") return [];
    const c = chunk as Record<string, unknown>;
    const usage = normaliseUsage(c.usage);
    if (usage) this.usage = usage;

    const choices = Array.isArray(c.choices) ? c.choices : [];
    const choice = (choices[0] ?? null) as Record<string, unknown> | null;
    if (!choice) return [];
    if (typeof choice.finish_reason === "string") this.finishReason = choice.finish_reason;

    // Streaming chunks carry `delta`; a few servers send `message` instead.
    const delta = (choice.delta ?? choice.message ?? {}) as Record<string, unknown>;
    const events: StreamEvent[] = [];
    if (typeof delta.content === "string" && delta.content) {
      this.textParts.push(delta.content);
      events.push({ type: "text", delta: delta.content });
    }
    if (Array.isArray(delta.tool_calls)) {
      delta.tool_calls.forEach((raw, position) => this.applyToolDelta(raw, position));
    }
    return events;
  }

  private applyToolDelta(raw: unknown, position: number) {
    if (!raw || typeof raw !== "object") return;
    const d = raw as Record<string, unknown>;
    const fn = (d.function ?? {}) as Record<string, unknown>;
    const id = typeof d.id === "string" && d.id ? d.id : null;

    // Prefer the explicit index; otherwise match by id; otherwise treat the
    // position within this chunk as the index (whole calls in one chunk).
    let index: number | undefined = typeof d.index === "number" ? d.index : undefined;
    if (index === undefined && id) {
      for (const [k, v] of this.calls) if (v.id === id) index = k;
      // A new id without an index starts a new call.
      index ??= this.calls.size ? Math.max(...this.calls.keys()) + 1 : 0;
    }
    index ??= position;

    let call = this.calls.get(index);
    if (!call) {
      if (this.calls.size >= MAX_TOOL_CALLS_PER_ROUND) return;
      call = { id: "", name: "", arguments: "" };
      this.calls.set(index, call);
      this.order.push(index);
    }
    if (id && !call.id) call.id = id;
    if (typeof fn.name === "string" && fn.name && fn.name !== call.name) {
      call.name = call.name ? call.name + fn.name : fn.name;
    }
    const args =
      typeof fn.arguments === "string"
        ? fn.arguments
        : fn.arguments && typeof fn.arguments === "object"
          ? JSON.stringify(fn.arguments) // Ollama sends an object
          : "";
    if (args && call.arguments.length < MAX_TOOL_ARGUMENT_CHARS) {
      call.arguments = (call.arguments + args).slice(0, MAX_TOOL_ARGUMENT_CHARS);
    }
  }

  get text(): string {
    return this.textParts.join("");
  }

  get toolCalls(): ToolCall[] {
    return this.order
      .map((i, n) => {
        const c = this.calls.get(i)!;
        return { id: c.id || `call_${n}`, name: c.name, arguments: c.arguments || "{}" };
      })
      .filter((c) => c.name);
  }
}

/**
 * Feeds a whole SSE body (as text chunks) through decoder and accumulator.
 * Used by the provider client and by the tests.
 */
export function parseSseChunks(
  chunks: Iterable<string>,
  onText?: (delta: string) => void,
): TurnAccumulator {
  const decoder = new SseDecoder();
  const acc = new TurnAccumulator();
  const feed = (payloads: string[]) => {
    for (const data of payloads) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(data);
      } catch {
        continue; // keepalive or partial garbage
      }
      for (const e of acc.apply(parsed)) onText?.(e.delta);
    }
  };
  for (const chunk of chunks) feed(decoder.push(chunk));
  feed(decoder.flush());
  return acc;
}
