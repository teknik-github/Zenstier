import { getTeamContext, isIpAccessDenied, type TeamContext } from "@/server/modules/teams/context";
import { clientIp } from "@/server/infrastructure/ratelimit/ratelimit";
import {
  exportQuerySchema,
  startAuditExport,
} from "@/server/modules/audit/audit-export";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function fail(status: number, error: string) {
  return Response.json({ error }, { status, headers: { "Cache-Control": "no-store" } });
}

/**
 * GET /api/audit/export?format=csv|jsonl[&from=YYYY-MM-DD][&to=YYYY-MM-DD][&action=…][&actor=email]
 *
 * The dashboard's download. Session-cookie auth; API clients use
 * /api/v1/audit instead. Every export is itself recorded in the audit log.
 */
export async function GET(request: Request) {
  let ctx: TeamContext;
  try {
    ctx = await getTeamContext();
  } catch (err) {
    if (isIpAccessDenied(err)) return fail(403, err.message);
    return fail(401, "Unauthorized");
  }
  if (!ctx.can("audit:read")) return fail(403, "Forbidden");

  // The download is a top-level GET, which SameSite=Lax lets a cross-site page
  // trigger. It would only land in the victim's own browser, but it would
  // still write an export row in their name; refuse it.
  const site = request.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") {
    return fail(403, "Cross-site request refused");
  }

  const url = new URL(request.url);
  // The form submits untouched fields as empty strings.
  const parsed = exportQuerySchema.safeParse(
    Object.fromEntries([...url.searchParams].filter(([, v]) => v !== "")),
  );
  if (!parsed.success) {
    return fail(400, parsed.error.issues[0]?.message ?? "Invalid filter");
  }

  const stream = await startAuditExport(
    {
      userId: ctx.user.id,
      teamId: ctx.team.id,
      ipAddress: clientIp(request.headers),
      userAgent: request.headers.get("user-agent")?.slice(0, 500) ?? null,
    },
    parsed.data,
  );

  const stamp = new Date().toISOString().slice(0, 10);
  const slug = ctx.team.slug.replace(/[^\w.-]/g, "_");
  const { format } = parsed.data;
  return new Response(stream, {
    headers: {
      "Content-Type":
        format === "csv" ? "text/csv; charset=utf-8" : "application/x-ndjson; charset=utf-8",
      "Content-Disposition": `attachment; filename="audit-${slug}-${stamp}.${format}"`,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
    },
  });
}
