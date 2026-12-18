import "server-only";
import { env } from "@/server/config/env";
import { logger } from "@/server/infrastructure/logger/logger";
import { ToolsUnsupportedError, type CallOptions, type LoopMessage, type ModelRound } from "./loop";
import { SseDecoder, TurnAccumulator } from "./stream";

const log = logger.child({ module: "ai-provider" });

export class AiError extends Error {
  constructor(
    message: string,
    /** Machine-readable reason, for channels that map it to a status. */
    readonly code:
      | "not_configured"
      | "forbidden"
      | "rate_limited"
      | "quota_exceeded"
      | "not_found"
      | "busy"
      | "provider"
      | "invalid" = "provider",
    /** For rate_limited: milliseconds until the next request is allowed. */
    readonly retryAfterMs?: number,
  ) {
    super(message);
    this.name = "AiError";
  }
}

/** Phrases providers use when they reject function calling. */
const TOOLS_REJECTED = /tool|function[ _-]?call|functions? (is|are) not supported/i;

/**
 * One streamed chat completion from an OpenAI-compatible endpoint.
 *
 * Plain fetch rather than a vendor SDK, so swapping DeepSeek for OpenAI,
 * Ollama or vLLM is a change of base URL, not of code.
 */
export async function callModel(
  model: string,
  messages: LoopMessage[],
  options: CallOptions & { tools: boolean; toolDefs: unknown[]; signal?: AbortSignal },
): Promise<ModelRound> {
  if (!env.AI_BASE_URL) throw new Error("AI_BASE_URL is not set");
  const url = `${env.AI_BASE_URL.replace(/\/$/, "")}/v1/chat/completions`;
  const withTools = options.tools && options.toolDefs.length > 0;
  const body: Record<string, unknown> = {
    model,
    messages,
    stream: true,
    // Usage on the final chunk, for insights and cache visibility.
    stream_options: { include_usage: true },
    temperature: 0.2,
    max_tokens: env.AI_MAX_OUTPUT_TOKENS,
  };
  if (withTools) {
    body.tools = options.toolDefs;
    body.tool_choice = options.toolChoice;
  }

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      signal: options.signal,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${env.AI_API_KEY}`,
      },
      body: JSON.stringify(body),
    });
  } catch (err) {
    if ((err as Error)?.name === "AbortError" || (err as Error)?.name === "TimeoutError") throw err;
    throw new AiError(`Could not reach the AI provider: ${String((err as Error)?.message ?? err).slice(0, 200)}`);
  }

  if (!response.ok || !response.body) {
    const detail = await response.text().catch(() => "");
    log.error("ai provider rejected the request", {
      status: response.status,
      detail: detail.slice(0, 300),
      tools: withTools,
    });
    if (withTools && (response.status === 400 || response.status === 422 || response.status === 404) && TOOLS_REJECTED.test(detail)) {
      throw new ToolsUnsupportedError();
    }
    // Never surface the provider's raw body: it can echo the API key back.
    throw new AiError(
      response.status === 429
        ? "The AI provider is rate limiting requests. Try again shortly."
        : `AI provider returned ${response.status}. Check AI_API_KEY, AI_BASE_URL and the model name.`,
    );
  }

  const reader = response.body.getReader();
  const textDecoder = new TextDecoder();
  const sse = new SseDecoder();
  const acc = new TurnAccumulator();
  const feed = (payloads: string[]) => {
    for (const data of payloads) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(data);
      } catch {
        continue; // keepalive or partial garbage
      }
      for (const e of acc.apply(parsed)) options.onText(e.delta);
    }
  };
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    feed(sse.push(textDecoder.decode(value, { stream: true })));
  }
  feed(sse.push(textDecoder.decode()));
  feed(sse.flush());

  return {
    text: acc.text,
    toolCalls: withTools ? acc.toolCalls : [],
    usage: acc.usage,
    finishReason: acc.finishReason,
  };
}
