import { z } from "zod";
import {
  ApiError,
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import { dispatchCommand } from "@/server/modules/commands/command.service";
import { dispatchCommandSchema } from "@/server/modules/commands/command.schema";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const bodySchema = z.object({
  command: z.string(),
  deviceIds: z.array(z.string()).optional(),
  groupId: z.string().optional().nullable(),
  timeoutMs: z.number().int().optional(),
  /** Send one message to the group's broadcast topic instead of per device. */
  broadcast: z.boolean().optional(),
});

/**
 * POST /api/v1/commands
 *
 * Dispatches exactly as the console does: same validation, rate limit, and
 * audit row (attributed to the token's creator and naming the token).
 * Returns 202 with the command ids to poll.
 */
export async function POST(request: Request) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "command:execute");

    let raw: unknown;
    try {
      raw = await request.json();
    } catch {
      throw new ApiError(400, "invalid_json", "Body must be JSON");
    }
    const body = bodySchema.safeParse(raw);
    if (!body.success) {
      throw new ApiError(400, "invalid_request", body.error.issues[0]?.message ?? "Invalid body");
    }
    const input = dispatchCommandSchema.safeParse({
      command: body.data.command,
      deviceIds: body.data.deviceIds ?? [],
      groupId: body.data.groupId ?? null,
      timeoutMs: body.data.timeoutMs ?? 60_000,
      useBroadcastTopic: body.data.broadcast ?? false,
    });
    if (!input.success) {
      throw new ApiError(400, "invalid_request", input.error.issues[0]?.message ?? "Invalid body");
    }

    let outcome;
    try {
      outcome = await dispatchCommand(ctx.userId, ctx.team.id, input.data, {
        apiTokenId: ctx.tokenId,
      });
    } catch (err) {
      // Dispatch failures are the caller's to fix (offline, rate limited,
      // unknown device), not server errors.
      throw new ApiError(409, "not_dispatched", err instanceof Error ? err.message : "Dispatch failed");
    }

    return Response.json(
      {
        batchId: outcome.batchId,
        dispatched: outcome.dispatched,
        skipped: outcome.skipped,
      },
      { status: 202, headers: { Location: `/api/v1/batches/${outcome.batchId}` } },
    );
  } catch (err) {
    return apiErrorResponse(err);
  }
}
