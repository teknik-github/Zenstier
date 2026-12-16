import type { NextRequest } from "next/server";
import { z } from "zod";
import { getTeamContext, isIpAccessDenied } from "@/server/modules/teams/context";
import {
  AiError,
  MAX_MESSAGE_CHARS,
  prepareAgentTurn,
  streamAgentTurn,
  type PreparedTurn,
} from "@/server/modules/ai/agent.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 300;

const bodySchema = z.object({
  sessionId: z.string().min(1).max(64).nullable().optional(),
  message: z.string().min(1).max(MAX_MESSAGE_CHARS),
  deviceIds: z.array(z.string().min(1).max(100)).max(100).default([]),
});

const STATUS: Record<AiError["code"], number> = {
  not_configured: 503,
  forbidden: 403,
  rate_limited: 429,
  quota_exceeded: 402,
  not_found: 404,
  busy: 409,
  provider: 502,
  invalid: 400,
};

/**
 * One agent turn, streamed as NDJSON: one AgentEvent per line.
 *
 * The conversation lives on the server (the session), so the client sends
 * only the new message. The agent itself is channel-agnostic; this route is
 * just the web channel's transport.
 */
export async function POST(request: NextRequest) {
  // Route handlers are reachable directly and the proxy excludes /api, so the
  // permission check has to happen here.
  let ctx;
  try {
    ctx = await getTeamContext();
  } catch (err) {
    if (isIpAccessDenied(err)) return new Response(err.message, { status: 403 });
    return new Response("Unauthorized", { status: 401 });
  }
  if (!ctx.can("ai:use")) {
    return new Response("Forbidden", { status: 403 });
  }

  let body: z.infer<typeof bodySchema>;
  try {
    body = bodySchema.parse(await request.json());
  } catch {
    return new Response("Invalid request", { status: 400 });
  }

  let turn: PreparedTurn;
  try {
    turn = await prepareAgentTurn({
      actor: { userId: ctx.user.id, teamId: ctx.team.id, permissions: ctx.permissions },
      sessionId: body.sessionId ?? null,
      message: body.message,
      deviceIds: body.deviceIds,
      channel: "web",
      signal: request.signal,
    });
  } catch (err) {
    if (err instanceof AiError) {
      return new Response(err.message, {
        status: STATUS[err.code],
        headers:
          err.code === "rate_limited" && err.retryAfterMs
            ? { "Retry-After": String(Math.ceil(err.retryAfterMs / 1000)) }
            : undefined,
      });
    }
    throw err;
  }

  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      let open = true;
      try {
        for await (const event of streamAgentTurn(turn)) {
          // A disconnect aborts the turn through request.signal; drain until it stops.
          if (!open) continue;
          try {
            controller.enqueue(encoder.encode(`${JSON.stringify(event)}\n`));
          } catch {
            open = false; // client went away
          }
        }
      } finally {
        try {
          controller.close();
        } catch {
          /* already closed */
        }
      }
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      "X-Accel-Buffering": "no",
      "Content-Encoding": "identity",
    },
  });
}
