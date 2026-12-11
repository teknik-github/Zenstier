import "server-only";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { clientAddress } from "@/server/infrastructure/net/client-ip";
import {
  checkInstanceBlocklist,
  checkTeamIpAccess,
  ipDenialMessage,
  recordIpDenial,
  type AccessVerdict,
} from "@/server/modules/access/ip-policy";
import { evaluateIpAccess } from "@/lib/ip";
import { hashToken } from "@/server/modules/tokens/token.service";
import type { Permission } from "@/server/modules/teams/permissions";
import { API_TOKEN_PREFIX } from "./api-token.service";

/** Requests per token per minute, across every endpoint. */
const REQUESTS_PER_MINUTE = 120;
/** lastUsedAt is bookkeeping; writing it on every request is wasted I/O. */
const LAST_USED_RESOLUTION_MS = 60_000;

export interface ApiContext {
  tokenId: string;
  /** The token's creator. Actions are attributed to them in the audit log. */
  userId: string;
  team: { id: string; name: string };
  can: (permission: Permission) => boolean;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message);
  }
}

export function apiErrorResponse(err: unknown): Response {
  if (err instanceof ApiError) {
    return Response.json(
      { error: err.code, message: err.message },
      { status: err.status, headers: err.headers },
    );
  }
  logger.error("api request failed", { module: "api", error: String(err) });
  return Response.json(
    { error: "internal", message: "Internal error" },
    { status: 500 },
  );
}

/**
 * Authenticates `Authorization: Bearer zst_api_…`.
 *
 * Every API route calls this itself. /api/v1 is outside the proxy matcher, and
 * the proxy is not an authorisation boundary anyway.
 *
 * Effective permissions are the token's own list intersected with what its
 * creator holds in the team *now*. Removing or demoting the creator therefore
 * shrinks or disables the token immediately, with no sweep to forget.
 *
 * The caller's address must pass the server blocklist, the team's lists and
 * the token's own allowlist, all of them. A refusal is a 403 naming the
 * address, audited at most once per window.
 */
export async function authenticateApi(request: Request): Promise<ApiContext> {
  const address = clientAddress(request.headers);
  // Before the token lookup: a blocked address learns nothing about tokens.
  const instance = checkInstanceBlocklist(address);
  if (!instance.allowed) {
    throw new ApiError(403, "ip_not_allowed", ipDenialMessage(address.ip, instance.reason, "server"));
  }

  const header = request.headers.get("authorization") ?? "";
  const [scheme, value] = header.split(" ", 2);
  if (scheme?.toLowerCase() !== "bearer" || !value?.startsWith(API_TOKEN_PREFIX)) {
    throw new ApiError(401, "unauthorized", "Missing or malformed bearer token", {
      "WWW-Authenticate": 'Bearer realm="zenstier"',
    });
  }

  const token = await prisma.apiToken.findUnique({
    where: { tokenHash: hashToken(value) },
    include: {
      team: { select: { id: true, name: true, ipAllowlist: true, ipBlocklist: true } },
    },
  });
  // One message for every failure, so the response does not reveal whether a
  // token exists, was revoked or expired.
  const invalid = new ApiError(401, "unauthorized", "Invalid or expired token", {
    "WWW-Authenticate": 'Bearer realm="zenstier", error="invalid_token"',
  });
  if (!token || token.revokedAt) throw invalid;
  if (token.expiresAt && token.expiresAt.getTime() <= Date.now()) throw invalid;

  const membership = await prisma.teamMember.findFirst({
    where: { teamId: token.teamId, userId: token.createdById },
    select: { role: { select: { permissions: true } } },
  });
  if (!membership) throw invalid;

  let verdict: AccessVerdict = checkTeamIpAccess(token.team, address);
  if (verdict.allowed && token.allowedCidrs.length > 0) {
    const own = evaluateIpAccess(address, { allowlist: token.allowedCidrs });
    if (!own.allowed) verdict = { ...own, scope: "token" };
  }
  if (!verdict.allowed) {
    await recordIpDenial({
      teamId: token.teamId,
      userId: token.createdById,
      address,
      reason: verdict.reason,
      scope: verdict.scope,
      via: "api",
      tokenId: token.id,
      tokenName: token.name,
      userAgent: request.headers.get("user-agent"),
    });
    throw new ApiError(
      403,
      "ip_not_allowed",
      ipDenialMessage(address.ip, verdict.reason, verdict.scope === "token" ? "token" : "team"),
    );
  }

  const wait = await consumeRateLimit(
    `api:token:${token.id}`,
    REQUESTS_PER_MINUTE,
    60_000,
  );
  if (wait > 0) {
    throw new ApiError(429, "rate_limited", "Too many requests", {
      "Retry-After": String(Math.ceil(wait / 1000)),
    });
  }

  const held = new Set(membership.role.permissions);
  const effective = new Set(token.permissions.filter((p) => held.has(p)));

  if (
    !token.lastUsedAt ||
    Date.now() - token.lastUsedAt.getTime() > LAST_USED_RESOLUTION_MS
  ) {
    await prisma.apiToken.update({
      where: { id: token.id },
      data: { lastUsedAt: new Date(), lastUsedIp: address.ip },
    });
  }

  return {
    tokenId: token.id,
    userId: token.createdById,
    team: { id: token.team.id, name: token.team.name },
    can: (p) => effective.has(p),
  };
}

export function requireApiPermission(ctx: ApiContext, permission: Permission) {
  if (!ctx.can(permission)) {
    throw new ApiError(403, "forbidden", `Token lacks ${permission}`);
  }
}
