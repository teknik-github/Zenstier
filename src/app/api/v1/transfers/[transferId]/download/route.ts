import { requireApiUser } from "@/server/modules/auth/session";
import { requirePermission } from "@/server/modules/teams/context";
import { openDownload } from "@/server/modules/transfers/transfer.service";
import { fileResponse, transferErrorResponse } from "@/server/modules/transfers/http";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ transferId: string }> };

/** Download a file pulled from a device. Session-authenticated. */
export async function GET(_request: Request, { params }: Ctx) {
  try {
    await requireApiUser();
    const ctx = await requirePermission("file:transfer");
    const { transferId } = await params;
    const file = await openDownload({ userId: ctx.user.id, teamId: ctx.team.id }, transferId);
    // RFC 6266: an ASCII fallback plus the exact UTF-8 name.
    const ascii = file.name.replace(/[^\x20-\x7e]|["\\]/g, "_");
    return fileResponse(file.stream, file.size, {
      "Content-Disposition": `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(file.name)}`,
    });
  } catch (err) {
    return transferErrorResponse(err);
  }
}
