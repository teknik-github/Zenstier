import { logsContext, logsErrorResponse } from "@/server/modules/logs/http";
import { LogsError, queryLogs } from "@/server/modules/logs/logs.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * One bounded log query on a device: the journal, a file under /var/log, or
 * the list of those files. The answer is relayed from the device and never
 * stored; the query itself is audited.
 */
export async function POST(request: Request, { params }: { params: Promise<{ deviceId: string }> }) {
  try {
    const ctx = await logsContext(request);
    const body = await request.json().catch(() => null);
    if (!body || typeof body !== "object") throw new LogsError("Invalid request");
    const { deviceId } = await params;
    const outcome = await queryLogs({ userId: ctx.user.id, teamId: ctx.team.id }, deviceId, body, { via: "web" });
    return Response.json(
      { request: outcome.request, result: outcome.result },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (err) {
    return logsErrorResponse(err);
  }
}
