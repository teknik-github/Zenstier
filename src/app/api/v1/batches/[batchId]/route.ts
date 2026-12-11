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

/**
 * GET /api/v1/batches/{batchId}
 *
 * Every per-device command of one dispatch. `finished` is true once all of
 * them have a terminal status, which is what a CI job polls for.
 */
export async function GET(
  request: Request,
  { params }: { params: Promise<{ batchId: string }> },
) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "command:read");
    const { batchId } = await params;

    const batch = await prisma.commandBatch.findFirst({
      where: { id: batchId, teamId: ctx.team.id },
      select: {
        id: true,
        command: true,
        createdAt: true,
        commands: { select: COMMAND_SELECT, orderBy: { createdAt: "asc" } },
      },
    });
    if (!batch) throw new ApiError(404, "not_found", "Batch not found");

    const commands = batch.commands.map(serializeCommand);
    return Response.json({
      batchId: batch.id,
      command: batch.command,
      createdAt: batch.createdAt.toISOString(),
      finished: commands.every((c) => c.finished),
      succeeded: commands.every((c) => c.status === "SUCCEEDED"),
      commands,
    });
  } catch (err) {
    return apiErrorResponse(err);
  }
}
