import {
  ApiError,
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import { getApprovalRequest } from "@/server/modules/approvals/approval.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET /api/v1/approvals/{requestId}
 *
 * Status of a command held for approval. Once `status` is APPROVED,
 * `batchId` points at /api/v1/batches/{batchId}. There is deliberately no
 * endpoint to approve: a decision needs a person in the dashboard, so a
 * leaked token can never approve its own requests.
 */
export async function GET(
  request: Request,
  { params }: { params: Promise<{ requestId: string }> },
) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "command:read");
    const { requestId } = await params;

    const row = await getApprovalRequest(ctx.team.id, requestId);
    if (!row) throw new ApiError(404, "not_found", "Approval request not found");

    // A PENDING row past its deadline is expired; the sweep just has not run.
    const status =
      row.status === "PENDING" && row.expiresAt.getTime() <= Date.now()
        ? "EXPIRED"
        : row.status;

    return Response.json({
      approvalRequestId: row.id,
      status,
      command: row.command,
      targetDeviceIds: row.targetDeviceIds,
      groupId: row.groupId,
      broadcast: row.useBroadcastTopic,
      reasons: row.reasons,
      reason: row.reason,
      requestedBy: row.requester.email,
      createdAt: row.createdAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      decidedBy: row.decidedBy?.email ?? null,
      decidedAt: row.decidedAt?.toISOString() ?? null,
      decisionNote: row.decisionNote,
      batchId: row.batchId,
      error: row.error,
    });
  } catch (err) {
    return apiErrorResponse(err);
  }
}
