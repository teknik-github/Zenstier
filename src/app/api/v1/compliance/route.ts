import { prisma } from "@/server/infrastructure/db/prisma";
import {
  ApiError,
  apiErrorResponse,
  authenticateApi,
  requireApiPermission,
} from "@/server/modules/api/api-auth";
import { describeRule, parseRuleConfig } from "@/lib/compliance";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const STATUSES = ["PASS", "FAIL", "UNKNOWN"] as const;

/**
 * GET /api/v1/compliance[?device=<deviceId>][&status=PASS|FAIL|UNKNOWN]
 *
 * The team's rules and their current result on each device in scope.
 */
export async function GET(request: Request) {
  try {
    const ctx = await authenticateApi(request);
    requireApiPermission(ctx, "device:read");

    const url = new URL(request.url);
    const statusParam = url.searchParams.get("status")?.toUpperCase();
    const deviceParam = url.searchParams.get("device");
    if (statusParam && !STATUSES.includes(statusParam as (typeof STATUSES)[number])) {
      throw new ApiError(400, "invalid_request", "status must be PASS, FAIL or UNKNOWN");
    }
    const status = statusParam as (typeof STATUSES)[number] | undefined;

    // The device id is resolved inside the token's team, so another team's
    // device is simply not found.
    let deviceFilter: string | undefined;
    if (deviceParam) {
      const device = await prisma.device.findFirst({
        where: { teamId: ctx.team.id, deviceId: deviceParam },
        select: { id: true },
      });
      if (!device) throw new ApiError(404, "not_found", "Device not found");
      deviceFilter = device.id;
    }

    const [rules, results] = await Promise.all([
      prisma.complianceRule.findMany({
        where: { teamId: ctx.team.id },
        orderBy: { name: "asc" },
        include: { group: { select: { id: true, name: true } } },
      }),
      prisma.complianceResult.findMany({
        where: {
          rule: { teamId: ctx.team.id },
          ...(deviceFilter ? { deviceId: deviceFilter } : {}),
          ...(status ? { status } : {}),
        },
        orderBy: [{ device: { name: "asc" } }, { rule: { name: "asc" } }],
        select: {
          ruleId: true,
          status: true,
          detail: true,
          since: true,
          evaluatedAt: true,
          device: { select: { deviceId: true, name: true } },
        },
      }),
    ]);

    return Response.json({
      rules: rules.map((r) => {
        const config = parseRuleConfig(r.type, r.config);
        return {
          id: r.id,
          name: r.name,
          type: r.type,
          config,
          description: config ? describeRule(config) : null,
          severity: r.severity,
          enabled: r.enabled,
          scope: r.scope,
          group: r.group ? { id: r.group.id, name: r.group.name } : null,
        };
      }),
      results: results.map((r) => ({
        ruleId: r.ruleId,
        deviceId: r.device.deviceId,
        deviceName: r.device.name,
        status: r.status,
        detail: r.detail,
        since: r.since.toISOString(),
        evaluatedAt: r.evaluatedAt.toISOString(),
      })),
    });
  } catch (err) {
    return apiErrorResponse(err);
  }
}
