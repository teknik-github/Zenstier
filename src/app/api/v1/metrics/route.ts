import { EXPOSITION_CONTENT_TYPE } from "@/server/modules/metrics/exposition";
import { checkMetricsAuth, metricsPage } from "@/server/modules/metrics/metrics.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET /api/v1/metrics — Prometheus text exposition, for the operator.
 *
 * Instance-wide, not per team. Authenticated with `Authorization: Bearer
 * <METRICS_TOKEN>` rather than an API token, because API tokens belong to a
 * team and this reports on all of them. With METRICS_TOKEN unset the endpoint
 * does not exist (404). Like the rest of /api/v1 it is outside the proxy, so
 * no session cookie is involved.
 */
export async function GET(request: Request) {
  const auth = checkMetricsAuth(request.headers.get("authorization"));
  if (auth === "disabled") {
    return new Response("Not Found\n", { status: 404 });
  }
  if (auth === "unauthorized") {
    return new Response("Unauthorized\n", {
      status: 401,
      headers: { "WWW-Authenticate": 'Bearer realm="zenstier-metrics"' },
    });
  }

  const body = await metricsPage();
  return new Response(body, {
    headers: {
      "Content-Type": EXPOSITION_CONTENT_TYPE,
      "Cache-Control": "no-store",
    },
  });
}
