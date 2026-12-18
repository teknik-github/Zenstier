import { auditRecordingView, transcript } from "@/server/modules/terminal/terminal.service";
import { assertNotCrossSite, terminalContext, terminalErrorResponse } from "@/server/modules/terminal/http";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * The recorded screen output of a session, for audit. Raw terminal bytes,
 * escape sequences included: `less -R` or `cat` in a terminal replays it.
 */
export async function GET(request: Request, { params }: { params: Promise<{ sessionId: string }> }) {
  try {
    const ctx = await terminalContext("terminal:read_transcripts");
    assertNotCrossSite(request);
    const { sessionId } = await params;
    const t = await transcript(ctx.team.id, sessionId);
    await auditRecordingView({ userId: ctx.user.id, teamId: ctx.team.id }, t.session, "log");
    const stamp = t.session.openedAt.toISOString().replace(/[:.]/g, "-");
    const name = `terminal-${t.session.device.name.replace(/[^\w.-]/g, "_")}-${stamp}.log`;
    return new Response(new Uint8Array(t.data), {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": `attachment; filename="${name}"`,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      },
    });
  } catch (err) {
    return terminalErrorResponse(err);
  }
}
