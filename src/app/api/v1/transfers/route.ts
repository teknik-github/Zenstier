import { requireApiUser } from "@/server/modules/auth/session";
import { getTeamContext } from "@/server/modules/teams/context";
import { startPush, TransferError } from "@/server/modules/transfers/transfer.service";
import { assertSameOrigin, json, transferErrorResponse } from "@/server/modules/transfers/http";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * Upload a file to push to a device. The body is the raw file, streamed to
 * disk: neither a Server Action (1 MB) nor multipart parsing (buffers the
 * whole body) suits files of tens of megabytes. Metadata rides in the query.
 *
 * Lives under /api/v1 to stay outside the proxy, whose body buffering would
 * truncate large uploads. Authenticated by session cookie.
 */
export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    await requireApiUser();
    // getTeamContext, not requirePermission: an IP refusal must become a 403
    // here, not a redirect to a page.
    const ctx = await getTeamContext();
    ctx.require("file:transfer");

    const q = new URL(request.url).searchParams;
    const deviceId = q.get("device") ?? "";
    const remotePath = q.get("path") ?? "";
    const fileName = q.get("name") ?? "";
    const modeRaw = q.get("mode");
    let mode: number | undefined;
    if (modeRaw) {
      if (!/^[0-7]{3,4}$/.test(modeRaw)) throw new TransferError("Mode must be octal, e.g. 644");
      mode = parseInt(modeRaw, 8);
    }
    if (!request.body) throw new TransferError("Empty upload");

    const result = await startPush(
      { userId: ctx.user.id, teamId: ctx.team.id },
      { deviceId, remotePath, fileName, mode, body: request.body },
    );
    // 202 either way: issued, or staged and held for a second member's
    // approval (`approval.requestId`), in which case nothing was sent yet.
    return json(202, result);
  } catch (err) {
    return transferErrorResponse(err);
  }
}
