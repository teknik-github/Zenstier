import { logsContext, logsErrorResponse } from "@/server/modules/logs/http";
import { LogsError, startFollow, type FollowEvent, type FollowHandle } from "@/server/modules/logs/logs.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// A live view lasts at most FOLLOW_MAX_SEC (30 min) plus slack.
export const maxDuration = 1900;

const HEARTBEAT_MS = 15_000;

/**
 * A live tail of a device's journal or of a file under /var/log, streamed as
 * NDJSON (one FollowEvent per line). Closing the request ends the session on
 * the device; so does the device's own time limit.
 */
export async function POST(request: Request, { params }: { params: Promise<{ deviceId: string }> }) {
  let ctx;
  let body: unknown;
  try {
    ctx = await logsContext(request);
    body = await request.json().catch(() => null);
    if (!body || typeof body !== "object") throw new LogsError("Invalid request");
  } catch (err) {
    return logsErrorResponse(err);
  }
  const { deviceId } = await params;

  const encoder = new TextEncoder();
  let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
  let closed = false;
  const backlog: FollowEvent[] = [];
  const write = (line: string) => {
    if (closed || !controller) return;
    try {
      controller.enqueue(encoder.encode(line));
    } catch {
      closed = true;
    }
  };
  const emit = (e: FollowEvent) => {
    if (!controller) backlog.push(e);
    else write(`${JSON.stringify(e)}\n`);
  };

  let handle: FollowHandle;
  try {
    handle = await startFollow({ userId: ctx.user.id, teamId: ctx.team.id }, deviceId, body, emit);
  } catch (err) {
    return logsErrorResponse(err);
  }

  let heartbeat: ReturnType<typeof setInterval> | undefined;
  const close = () => {
    if (heartbeat) clearInterval(heartbeat);
    void handle.stop("viewer left");
    if (closed) return;
    closed = true;
    try {
      controller?.close();
    } catch {
      /* already closed */
    }
  };

  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
      for (const e of backlog.splice(0)) write(`${JSON.stringify(e)}\n`);
      // Keeps proxies from timing out a quiet log.
      heartbeat = setInterval(() => write(`{"type":"ping"}\n`), HEARTBEAT_MS);
      request.signal.addEventListener("abort", close);
      void handle.done.then(close);
    },
    cancel() {
      close();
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
