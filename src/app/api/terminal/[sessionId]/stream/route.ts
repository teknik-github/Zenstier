import type { NextRequest } from "next/server";
import { subscribe, terminalChannel } from "@/server/infrastructure/events/bus";
import { replay } from "@/server/modules/terminal/terminal.service";
import { terminalContext, terminalErrorResponse } from "@/server/modules/terminal/http";
import type { SseEvent } from "@/lib/protocol";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const HEARTBEAT_MS = 15_000;

/**
 * Live output of the caller's own terminal. Subscribes before reading the
 * stored transcript, so nothing falls in the gap; the browser drops frames
 * whose seq it has already drawn.
 */
export async function GET(request: NextRequest, { params }: { params: Promise<{ sessionId: string }> }) {
  let ctx;
  try {
    ctx = await terminalContext("terminal:open");
  } catch (err) {
    return terminalErrorResponse(err);
  }
  const { sessionId } = await params;
  const after = Math.max(0, Number(request.nextUrl.searchParams.get("after")) || 0);

  const encoder = new TextEncoder();
  let closed = false;
  let heartbeat: ReturnType<typeof setInterval> | undefined;

  // Ownership is checked by replay() before any byte is streamed.
  let history;
  const pending: SseEvent[] = [];
  let live = false;
  let sink: ((e: SseEvent) => void) | undefined;
  const unsubscribe = subscribe([terminalChannel(sessionId)], (event) => {
    if (live) sink?.(event);
    else if (pending.length < 2000) pending.push(event);
  });
  try {
    history = await replay({ userId: ctx.user.id, teamId: ctx.team.id }, sessionId, after);
  } catch (err) {
    unsubscribe();
    return terminalErrorResponse(err);
  }

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const cleanup = () => {
        if (closed) return;
        closed = true;
        unsubscribe();
        if (heartbeat) clearInterval(heartbeat);
        try {
          controller.close();
        } catch {
          /* already closed */
        }
      };
      const write = (chunk: string) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(chunk));
        } catch {
          cleanup();
        }
      };
      const send = (event: SseEvent) => {
        write(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
        if (event.type === "terminal.exit") cleanup();
      };

      write("retry: 2000\n\n");
      for (const f of history.frames) {
        send({ type: "terminal.output", sessionId, seq: f.seq, data: f.data });
      }
      if (history.closed) {
        send({ type: "terminal.exit", sessionId, code: null, reason: "closed" });
        return;
      }
      sink = send;
      live = true;
      for (const e of pending) send(e);
      pending.length = 0;

      heartbeat = setInterval(() => write(`: ka\n\n`), HEARTBEAT_MS);
      request.signal.addEventListener("abort", cleanup);
    },
    cancel() {
      closed = true;
      unsubscribe();
      if (heartbeat) clearInterval(heartbeat);
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
      "Content-Encoding": "identity",
    },
  });
}
