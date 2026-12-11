import { prisma } from "@/server/infrastructure/db/prisma";
import {
  ApiError,
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import { DEVICE_INCLUDE, serializeDevice } from "@/server/modules/api/serialize";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/v1/devices/{deviceId} */
export async function GET(
  request: Request,
  { params }: { params: Promise<{ deviceId: string }> },
) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "device:read");
    const { deviceId } = await params;

    const device = await prisma.device.findFirst({
      where: { teamId: ctx.team.id, deviceId },
      include: DEVICE_INCLUDE,
    });
    if (!device) throw new ApiError(404, "not_found", "Device not found");

    return Response.json({ device: serializeDevice(device) });
  } catch (err) {
    return apiErrorResponse(err);
  }
}
