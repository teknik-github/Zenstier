import { prisma } from "@/server/infrastructure/db/prisma";
import {
  ApiError,
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import { COMMAND_SELECT, serializeCommand } from "@/server/modules/api/serialize";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/v1/commands/{commandId} */
export async function GET(
  request: Request,
  { params }: { params: Promise<{ commandId: string }> },
) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "command:read");
    const { commandId } = await params;

    const command = await prisma.command.findFirst({
      where: { id: commandId, teamId: ctx.team.id },
      select: COMMAND_SELECT,
    });
    if (!command) throw new ApiError(404, "not_found", "Command not found");

    return Response.json({ command: serializeCommand(command) });
  } catch (err) {
    return apiErrorResponse(err);
  }
}
