import { z } from "zod";
import {
  ApiError,
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import {
  decodeCursor,
  encodeCursor,
  isAuditAction,
  readAuditPage,
  serializeAudit,
} from "@/server/modules/audit/audit-log";
import type { AuditAction } from "@/generated/prisma/enums";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const querySchema = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(100),
  order: z.enum(["asc", "desc"]).default("desc"),
  cursor: z.string().max(200).optional(),
  since: z.iso.datetime({ offset: true }).optional(),
  until: z.iso.datetime({ offset: true }).optional(),
  action: z
    .string()
    .refine(isAuditAction, "Unknown action")
    .optional(),
  actor: z.string().trim().max(320).optional(),
});

/**
 * GET /api/v1/audit[?limit=1..500][&order=desc|asc][&cursor=…]
 *                  [&since=ISO][&until=ISO][&action=ACTION][&actor=email]
 *
 * The team's audit log, newest first by default. Pass `nextCursor` back as
 * `cursor` (with the same filters and order) for the next page; it is null on
 * the last one. `since` is inclusive, `until` exclusive.
 *
 * To tail the log with `order=asc`, also pass `until` of about a minute ago:
 * a row is stamped when its transaction writes it, so one still committing
 * can appear just behind a cursor that has already moved past it.
 *
 * Reads are not themselves audited, unlike the dashboard export: a collector
 * polling this every minute would otherwise bury the log in its own reads.
 */
export async function GET(request: Request) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "audit:read");

    const url = new URL(request.url);
    const query = querySchema.safeParse(
      Object.fromEntries([...url.searchParams].filter(([, v]) => v !== "")),
    );
    if (!query.success) {
      throw new ApiError(400, "invalid_request", query.error.issues[0]?.message ?? "Invalid query");
    }
    const q = query.data;

    let after = null;
    if (q.cursor) {
      after = decodeCursor(q.cursor);
      if (!after) throw new ApiError(400, "invalid_request", "Malformed cursor");
    }

    // One extra row tells us whether another page exists without a count.
    const rows = await readAuditPage(
      ctx.team.id,
      {
        from: q.since ? new Date(q.since) : null,
        to: q.until ? new Date(q.until) : null,
        action: (q.action as AuditAction | undefined) ?? null,
        actor: q.actor ?? null,
      },
      { after, order: q.order, limit: q.limit + 1 },
    );
    const page = rows.slice(0, q.limit);
    const more = rows.length > q.limit;

    return Response.json(
      {
        events: page.map(serializeAudit),
        nextCursor: more ? encodeCursor(page[page.length - 1]!) : null,
      },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (err) {
    return apiErrorResponse(err);
  }
}
