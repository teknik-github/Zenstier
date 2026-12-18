import type { NextRequest } from "next/server";
import { z } from "zod";
import { auditRecordingView, recording, TerminalError } from "@/server/modules/terminal/terminal.service";
import { assertNotCrossSite, terminalContext, terminalErrorResponse } from "@/server/modules/terminal/http";
import { toAsciicast, type RecordingFrame } from "@/lib/terminal-recording";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const querySchema = z.object({
  format: z.enum(["json", "cast"]).default("json"),
});

/**
 * A closed session's recorded output with per-frame timing, for replay.
 * `?format=cast` returns the same recording as an asciicast v2 download.
 *
 * Same authorization as the transcript: `terminal:read_transcripts` (not
 * `audit:read`, which the read-only Viewer role has), scoped to the team.
 * Every fetch is audited as TERMINAL_REPLAYED before any output is returned.
 */
export async function GET(request: NextRequest, { params }: { params: Promise<{ sessionId: string }> }) {
  try {
    const ctx = await terminalContext("terminal:read_transcripts");
    assertNotCrossSite(request);
    const query = querySchema.safeParse({ format: request.nextUrl.searchParams.get("format") ?? undefined });
    if (!query.success) throw new TerminalError("Unknown format", 400);
    const { sessionId } = await params;

    const { session, frames } = await recording(ctx.team.id, sessionId);
    const format = query.data.format;
    await auditRecordingView(
      { userId: ctx.user.id, teamId: ctx.team.id },
      session,
      format === "cast" ? "cast" : "replay",
    );

    if (format === "cast") {
      const firstAt = frames.find((f) => f.at)?.at ?? session.openedAt;
      const body = toAsciicast(
        {
          width: session.cols,
          height: session.rows,
          timestamp: firstAt.getTime() / 1000,
          title: `${session.device.name} (${session.user.name ?? session.user.email})`,
        },
        frames.map((f) => ({ at: f.at?.getTime() ?? null, data: f.data })),
      );
      const stamp = session.openedAt.toISOString().replace(/[:.]/g, "-");
      const name = `terminal-${session.device.name.replace(/[^\w.-]/g, "_")}-${stamp}.cast`;
      return new Response(body, {
        headers: {
          "Content-Type": "application/x-asciicast",
          "Content-Disposition": `attachment; filename="${name}"`,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
        },
      });
    }

    return Response.json(
      {
        session: {
          id: session.id,
          cols: session.cols,
          rows: session.rows,
          openedAt: session.openedAt.toISOString(),
          closedAt: session.closedAt?.toISOString() ?? null,
          closeReason: session.closeReason,
          exitCode: session.exitCode,
          transcriptBytes: session.transcriptBytes,
          transcriptFull: session.transcriptFull,
          user: session.user.name ?? session.user.email,
          device: session.device,
        },
        frames: frames.map(
          (f): RecordingFrame => ({
            seq: f.seq,
            at: f.at?.getTime() ?? null,
            d: Buffer.from(f.data).toString("base64"),
          }),
        ),
      },
      { headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } },
    );
  } catch (err) {
    return terminalErrorResponse(err);
  }
}
