import "server-only";
import { getTeamContext, type TeamContext } from "@/server/modules/teams/context";
import type { Permission } from "@/server/modules/teams/permissions";
import { TerminalError } from "./terminal.service";
import { logger } from "@/server/infrastructure/logger/logger";

const log = logger.child({ module: "terminal-http" });

/** Session-cookie auth for terminal routes; 401/403 instead of a redirect. */
export async function terminalContext(permission: Permission): Promise<TeamContext> {
  let ctx: TeamContext;
  try {
    ctx = await getTeamContext();
  } catch {
    throw new TerminalError("Unauthorized", 401);
  }
  if (!ctx.can(permission)) throw new TerminalError("Forbidden", 403);
  return ctx;
}

export function terminalErrorResponse(err: unknown) {
  if (err instanceof TerminalError) {
    return Response.json({ error: err.message }, { status: err.status, headers: { "Cache-Control": "no-store" } });
  }
  log.error("terminal request failed", { error: String(err) });
  return Response.json({ error: "Internal error" }, { status: 500 });
}
