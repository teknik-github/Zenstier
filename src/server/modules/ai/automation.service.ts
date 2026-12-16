import "server-only";
import { env } from "@/server/config/env";
import { logger } from "@/server/infrastructure/logger/logger";
import { AiError, prepareAgentTurn, streamAgentTurn, type AgentActor } from "./agent.service";
import type { ToolName } from "./tool-schemas";

const log = logger.child({ module: "ai-automation" });

/**
 * Runs one agent turn with nobody watching, for alert investigations and
 * scheduled tasks. Same agent, same tools, same limits as the console: the
 * actor's permissions scope every tool, `prepareAgentTurn` enforces ai:use,
 * the hourly rate limit and the team quota, and the loop is bounded by
 * AI_MAX_TOOL_ROUNDS, AI_TURN_TIMEOUT_SEC and the token budget.
 *
 * Proposals are stored as usual and reported back; nothing here can run one.
 */

/**
 * Unattended runs may not write to the member's personal memory: those notes
 * apply without review, and an unattended run read device output nobody
 * looked at. Team notes are already reviewed, but a run that cannot write
 * either is simpler to reason about.
 */
export const UNATTENDED_EXCLUDED_TOOLS: readonly ToolName[] = ["remember"];

export interface UnattendedResult {
  status: "succeeded" | "failed" | "skipped";
  /** Machine-readable reason for skipped/failed (an AiError code, or "error"). */
  reasonCode?: string;
  reason?: string;
  sessionId: string | null;
  text: string;
  proposals: { id: string; command: string }[];
  promptTokens: number;
  completionTokens: number;
}

export async function runUnattended(input: {
  actor: AgentActor;
  message: string;
  title: string;
  channel: "alert" | "task";
  deviceIds?: string[];
}): Promise<UnattendedResult> {
  const result: UnattendedResult = {
    status: "succeeded",
    sessionId: null,
    text: "",
    proposals: [],
    promptTokens: 0,
    completionTokens: 0,
  };

  let turn;
  try {
    turn = await prepareAgentTurn({
      actor: input.actor,
      message: input.message,
      title: input.title,
      channel: input.channel,
      deviceIds: input.deviceIds,
      excludeTools: UNATTENDED_EXCLUDED_TOOLS,
    });
  } catch (err) {
    if (err instanceof AiError) {
      // Permission, configuration, rate limit, quota: nothing was sent.
      return { ...result, status: "skipped", reasonCode: err.code, reason: err.message };
    }
    throw err;
  }
  result.sessionId = turn.sessionId;

  let streamed = "";
  for await (const e of streamAgentTurn(turn)) {
    switch (e.type) {
      case "text":
        streamed += e.delta;
        break;
      case "proposal":
        result.proposals.push({ id: e.proposal.id, command: e.proposal.command });
        break;
      case "usage":
        result.promptTokens = e.promptTokens;
        result.completionTokens = e.completionTokens;
        break;
      case "error":
        result.status = "failed";
        result.reasonCode = "error";
        result.reason = e.message;
        break;
      case "done":
        result.text = e.text;
        break;
    }
  }
  if (!result.text) result.text = streamed;
  log.info("unattended ai turn", {
    channel: input.channel,
    sessionId: result.sessionId,
    status: result.status,
    proposals: result.proposals.length,
  });
  return result;
}

/** Absolute dashboard link when AUTH_URL is set, else a path. */
export function dashboardLink(path: string): string {
  const base = env.AUTH_URL?.replace(/\/$/, "");
  return base ? `${base}${path}` : path;
}
