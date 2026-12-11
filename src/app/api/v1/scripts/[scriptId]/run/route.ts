import { z } from "zod";
import {
  ApiError,
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import { runScriptSchema } from "@/server/modules/scripts/script.schema";
import { ScriptError, runScript } from "@/server/modules/scripts/script.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const bodySchema = z.object({
  /** Values by parameter name. Numbers and booleans may be sent as JSON or text. */
  parameters: z.record(z.string(), z.unknown()).optional(),
  /** Pin a version; defaults to the latest. */
  version: z.number().int().positive().optional(),
  deviceIds: z.array(z.string()).optional(),
  groupId: z.string().optional().nullable(),
  timeoutMs: z.number().int().optional(),
  /** Send one message to the group's broadcast topic instead of per device. */
  broadcast: z.boolean().optional(),
});

/**
 * POST /api/v1/scripts/{id or name}/run
 *
 * Validates the parameters against the script version, then dispatches
 * exactly as POST /api/v1/commands does. The audit row names the script,
 * version, values and token. Returns 202 with the command ids to poll.
 */
export async function POST(
  request: Request,
  { params }: { params: Promise<{ scriptId: string }> },
) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "command:execute");
    const { scriptId } = await params;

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
    const input = runScriptSchema.safeParse({
      version: body.data.version,
      parameters: body.data.parameters ?? {},
      deviceIds: body.data.deviceIds ?? [],
      groupId: body.data.groupId ?? null,
      broadcast: body.data.broadcast ?? false,
      timeoutMs: body.data.timeoutMs ?? 60_000,
    });
    if (!input.success) {
      throw new ApiError(400, "invalid_request", input.error.issues[0]?.message ?? "Invalid body");
    }

    let result;
    try {
      result = await runScript(ctx.userId, ctx.team.id, scriptId, input.data, {
        apiTokenId: ctx.tokenId,
      });
    } catch (err) {
      if (err instanceof ScriptError) {
        throw err.notFound
          ? new ApiError(404, "not_found", err.message)
          : new ApiError(400, "invalid_request", err.message);
      }
      // Dispatch failures are the caller's to fix (offline, rate limited,
      // unknown device), not server errors.
      throw new ApiError(409, "not_dispatched", err instanceof Error ? err.message : "Dispatch failed");
    }

    const { outcome, script } = result;
    // Same shape as POST /api/v1/commands when the approval policy holds it.
    if (outcome.approval) {
      return Response.json(
        {
          status: "pending_approval",
          approvalRequestId: outcome.approval.requestId,
          expiresAt: outcome.approval.expiresAt,
          reasons: outcome.approval.reasons,
          batchId: null,
          dispatched: [],
          skipped: [],
          script,
        },
        {
          status: 202,
          headers: { Location: `/api/v1/approvals/${outcome.approval.requestId}` },
        },
      );
    }
    return Response.json(
      {
        status: "dispatched",
        batchId: outcome.batchId,
        dispatched: outcome.dispatched,
        skipped: outcome.skipped,
        script,
      },
      { status: 202, headers: { Location: `/api/v1/batches/${outcome.batchId}` } },
    );
  } catch (err) {
    return apiErrorResponse(err);
  }
}
