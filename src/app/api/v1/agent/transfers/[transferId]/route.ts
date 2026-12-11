import {
  openStagedForAgent,
  receiveFromAgent,
  TransferError,
} from "@/server/modules/transfers/transfer.service";
import { bearer, fileResponse, json, transferErrorResponse } from "@/server/modules/transfers/http";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ transferId: string }> };

/**
 * The agent's side of a file transfer. Authorised solely by the one-time
 * token delivered in the command, over the device's own MQTT topic.
 */
export async function GET(request: Request, { params }: Ctx) {
  try {
    const token = bearer(request);
    if (!token) throw new TransferError("Unauthorized", 401);
    const { transferId } = await params;
    const { stream, size } = await openStagedForAgent(transferId, token);
    return fileResponse(stream, size);
  } catch (err) {
    return transferErrorResponse(err);
  }
}

export async function PUT(request: Request, { params }: Ctx) {
  try {
    const token = bearer(request);
    if (!token) throw new TransferError("Unauthorized", 401);
    if (!request.body) throw new TransferError("Empty body");
    const { transferId } = await params;
    const stored = await receiveFromAgent(transferId, token, request.body);
    return json(201, { bytes: stored.size, sha256: stored.sha256 });
  } catch (err) {
    return transferErrorResponse(err);
  }
}
