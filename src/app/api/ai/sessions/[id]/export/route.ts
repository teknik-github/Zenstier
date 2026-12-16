import type { NextRequest } from "next/server";
import { getTeamContext, isIpAccessDenied } from "@/server/modules/teams/context";
import { AiError } from "@/server/modules/ai/provider";
import { getSessionDetail, sessionToMarkdown } from "@/server/modules/ai/session.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Downloads one of the caller's own conversations as Markdown or JSON. */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  let ctx;
  try {
    ctx = await getTeamContext();
  } catch (err) {
    if (isIpAccessDenied(err)) return new Response(err.message, { status: 403 });
    return new Response("Unauthorized", { status: 401 });
  }
  if (!ctx.can("ai:use")) return new Response("Forbidden", { status: 403 });

  const { id } = await params;
  const format = request.nextUrl.searchParams.get("format") === "json" ? "json" : "md";
  let detail;
  try {
    // Scoped by team and user: another member's session is a 404.
    detail = await getSessionDetail({ userId: ctx.user.id, teamId: ctx.team.id }, id);
  } catch (err) {
    if (err instanceof AiError) return new Response(err.message, { status: 404 });
    throw err;
  }

  const slug = detail.session.title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "conversation";
  const name = `zenstier-ai-${slug}-${detail.session.createdAt.slice(0, 10)}.${format}`;
  const body = format === "json" ? JSON.stringify(detail, null, 2) : sessionToMarkdown(detail);
  return new Response(body, {
    headers: {
      "Content-Type": format === "json" ? "application/json; charset=utf-8" : "text/markdown; charset=utf-8",
      "Content-Disposition": `attachment; filename="${name}"`,
      "Cache-Control": "no-store",
    },
  });
}
