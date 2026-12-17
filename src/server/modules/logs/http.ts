import "server-only";
import { getTeamContext, isIpAccessDenied, type TeamContext } from "@/server/modules/teams/context";
import { assertSameOrigin } from "@/server/modules/transfers/http";
import { TransferError } from "@/server/modules/transfers/transfer.service";
import { logger } from "@/server/infrastructure/logger/logger";
import { LogsError } from "./logs.service";

const log = logger.child({ module: "logs-http" });

/**
 * Session-cookie auth for the log routes: same-origin only, the team's IP
 * restrictions (403, not a redirect), and device:read_logs. The service
 * checks the permission again, fresh from the role.
 */
export async function logsContext(request: Request): Promise<TeamContext> {
  try {
    assertSameOrigin(request);
  } catch (err) {
    if (err instanceof TransferError) throw new LogsError(err.message, 403, "forbidden");
    throw err;
  }
  let ctx: TeamContext;
  try {
    ctx = await getTeamContext();
  } catch (err) {
    if (isIpAccessDenied(err)) throw new LogsError(err.message, 403, "forbidden");
    throw new LogsError("Unauthorized", 401, "forbidden");
  }
  if (!ctx.can("device:read_logs")) throw new LogsError("Forbidden", 403, "forbidden");
  return ctx;
}

export function logsErrorResponse(err: unknown) {
  if (err instanceof LogsError) {
    return Response.json(
      { error: err.message, code: err.code },
      { status: err.status, headers: { "Cache-Control": "no-store" } },
    );
  }
  log.error("log request failed", { error: String(err) });
  return Response.json({ error: "Internal error" }, { status: 500 });
}
