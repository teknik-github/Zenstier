import { prisma } from "@/server/infrastructure/db/prisma";
import {
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import { DEVICE_INCLUDE, serializeDevice } from "@/server/modules/api/serialize";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/v1/devices[?status=ONLINE|OFFLINE][&group=<groupId>] */
export async function GET(request: Request) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "device:read");

    const url = new URL(request.url);
    const status = url.searchParams.get("status")?.toUpperCase();
    const group = url.searchParams.get("group");

    const devices = await prisma.device.findMany({
      where: {
        teamId: ctx.team.id,
        ...(status === "ONLINE" || status === "OFFLINE" ? { status } : {}),
        ...(group ? { groupId: group } : {}),
      },
      orderBy: { name: "asc" },
      include: DEVICE_INCLUDE,
    });

    return Response.json({ devices: devices.map(serializeDevice) });
  } catch (err) {
    return apiErrorResponse(err);
  }
}
