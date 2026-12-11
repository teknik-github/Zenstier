import "server-only";
import { randomBytes } from "node:crypto";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { hashToken } from "@/server/modules/tokens/token.service";
import type { TeamContext } from "@/server/modules/teams/context";
import type { Permission } from "@/server/modules/teams/permissions";
import { parseAddressRestriction } from "@/server/modules/access/ip-policy";

export const API_TOKEN_PREFIX = "zst_api_";

/** Per token. A token is usually pinned to one CI runner or a small range. */
export const MAX_TOKEN_CIDRS = 50;

/**
 * Permissions a token may carry: exactly what the REST API can exercise.
 * Granting a token team:manage_roles would be meaningless today and dangerous
 * the day someone adds an endpoint for it without thinking about tokens.
 */
export const API_TOKEN_PERMISSIONS = [
  "device:read",
  "command:read",
  "command:execute",
  "audit:read",
] as const satisfies readonly Permission[];

export type ApiTokenPermission = (typeof API_TOKEN_PERMISSIONS)[number];

export function isApiTokenPermission(p: string): p is ApiTokenPermission {
  return (API_TOKEN_PERMISSIONS as readonly string[]).includes(p);
}

export interface CreatedApiToken {
  id: string;
  /** Shown to the user exactly once. */
  plaintext: string;
}

export async function createApiToken(
  ctx: TeamContext,
  input: {
    name: string;
    permissions: string[];
    expiresInDays: number | null;
    /** Addresses/CIDRs, one per line or comma-separated. Empty: no restriction. */
    allowedCidrs?: string | string[];
  },
): Promise<CreatedApiToken> {
  const requested = [...new Set(input.permissions)];
  if (requested.length === 0) throw new Error("Choose at least one permission");
  for (const p of requested) {
    if (!isApiTokenPermission(p)) throw new Error(`${p} cannot be granted to a token`);
    // No escalation through a token: you cannot hand out what you lack.
    if (!ctx.can(p)) throw new Error(`You do not hold ${p}`);
  }
  const allowedCidrs = parseAddressRestriction(input.allowedCidrs, MAX_TOKEN_CIDRS);

  // 256 bits of CSPRNG output, so SHA-256 is the right hash (see hashToken).
  const plaintext = `${API_TOKEN_PREFIX}${randomBytes(32).toString("base64url")}`;
  const expiresAt = input.expiresInDays
    ? new Date(Date.now() + input.expiresInDays * 86_400_000)
    : null;

  const token = await prisma.$transaction(async (tx) => {
    const created = await tx.apiToken.create({
      data: {
        teamId: ctx.team.id,
        createdById: ctx.user.id,
        name: input.name,
        tokenPrefix: plaintext.slice(0, API_TOKEN_PREFIX.length + 6),
        tokenHash: hashToken(plaintext),
        permissions: requested,
        expiresAt,
        allowedCidrs,
      },
    });
    await tx.auditLog.create({
      data: {
        userId: ctx.user.id,
        teamId: ctx.team.id,
        action: AuditAction.API_TOKEN_CREATED,
        targetType: "api_token",
        targetId: created.id,
        metadata: {
          name: input.name,
          permissions: requested,
          expiresAt: expiresAt?.toISOString() ?? null,
          ...(allowedCidrs.length ? { allowedCidrs } : {}),
        },
      },
    });
    return created;
  });

  return { id: token.id, plaintext };
}

export async function revokeApiToken(ctx: TeamContext, tokenId: string) {
  // Scoped to the team: another team's token id simply matches nothing.
  const token = await prisma.apiToken.findFirst({
    where: { id: tokenId, teamId: ctx.team.id },
  });
  if (!token) throw new Error("Token not found");
  if (token.revokedAt) return;

  await prisma.$transaction([
    prisma.apiToken.update({
      where: { id: token.id },
      data: { revokedAt: new Date() },
    }),
    prisma.auditLog.create({
      data: {
        userId: ctx.user.id,
        teamId: ctx.team.id,
        action: AuditAction.API_TOKEN_REVOKED,
        targetType: "api_token",
        targetId: token.id,
        metadata: { name: token.name },
      },
    }),
  ]);
}

export function listApiTokens(teamId: string) {
  return prisma.apiToken.findMany({
    where: { teamId },
    orderBy: [{ revokedAt: { sort: "asc", nulls: "first" } }, { createdAt: "desc" }],
    include: { createdBy: { select: { name: true, email: true } } },
  });
}
