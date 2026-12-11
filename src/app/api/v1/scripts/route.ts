import {
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import { listScripts, serializeScript } from "@/server/modules/scripts/script.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET /api/v1/scripts[?archived=1]
 *
 * Saved scripts with their latest version's body and parameter definitions.
 * Archived scripts are listed only when asked for.
 */
export async function GET(request: Request) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "command:read");

    const url = new URL(request.url);
    const includeArchived = ["1", "true"].includes(url.searchParams.get("archived") ?? "");
    const scripts = await listScripts(ctx.team.id, { includeArchived });

    return Response.json({ scripts: scripts.map(serializeScript) });
  } catch (err) {
    return apiErrorResponse(err);
  }
}
