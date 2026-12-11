import "server-only";
import { getTeamContext, isIpAccessDenied, type TeamContext } from "@/server/modules/teams/context";
import type { Permission } from "@/server/modules/teams/permissions";
import { TerminalError } from "./terminal.service";
import { logger } from "@/server/infrastructure/logger/logger";

const log = logger.child({ module: "terminal-http" });

/** Session-cookie auth for terminal routes; 401/403 instead of a redirect. */
export async function terminalContext(permission: Permission): Promise<TeamContext> {
  let ctx: TeamContext;
  try {
    ctx = await getTeamContext();
  } catch (err) {
    if (isIpAccessDenied(err)) throw new TerminalError(err.message, 403);
    throw new TerminalError("Unauthorized", 401);
  }
  if (!ctx.can(permission)) throw new TerminalError("Forbidden", 403);
  return ctx;
}

/**
 * Refuses cross-site requests to routes that write an audit row on GET, so
 * another site cannot plant "viewed a recording" entries by linking to them.
 * A typed URL or bookmark ("none") and non-browser clients (no header) pass.
 */
export function assertNotCrossSite(request: Request) {
  const site = request.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") {
    throw new TerminalError("Cross-site request refused", 403);
  }
}

export function terminalErrorResponse(err: unknown) {
  if (err instanceof TerminalError) {
    return Response.json({ error: err.message }, { status: err.status, headers: { "Cache-Control": "no-store" } });
  }
  log.error("terminal request failed", { error: String(err) });
  return Response.json({ error: "Internal error" }, { status: 500 });
}
