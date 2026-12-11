import "server-only";
import type { Prisma } from "@/generated/prisma/client";
import { AuditAction } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { canVerifyClientAddress } from "@/server/infrastructure/net/client-ip";
import {
  evaluateIpAccess,
  parseCidrList,
  type ClientAddress,
  type IpDenyReason,
} from "@/lib/ip";

const log = logger.child({ module: "access" });

/** Which list refused the address. */
export type IpDenyScope = "instance" | "team" | "token" | "enrollment";

export type AccessVerdict =
  | { allowed: true }
  | { allowed: false; reason: IpDenyReason; scope: IpDenyScope };

/**
 * Thrown by getTeamContext when the caller's address may not use the team.
 * Route handlers turn it into a 403 and pages redirect to /access-denied.
 */
export class IpAccessDeniedError extends Error {
  constructor(
    readonly ip: string | null,
    readonly reason: IpDenyReason,
    readonly scope: IpDenyScope,
    readonly teamName: string | null,
  ) {
    super(ipDenialMessage(ip, reason, teamName ? "team" : "server"));
    this.name = "IpAccessDeniedError";
  }
}

export function isIpAccessDenied(err: unknown): err is IpAccessDeniedError {
  return err instanceof Error && err.name === "IpAccessDeniedError";
}

/** The sentence a blocked person reads. */
export function ipDenialMessage(
  ip: string | null,
  reason: IpDenyReason,
  what: "team" | "server" | "token" | "enrollment token",
): string {
  const shown = ip ?? "unknown";
  if (reason === "unverified") {
    return (
      `Your IP address (${shown}) cannot be verified, and this ${what} only allows listed addresses. ` +
      "The server administrator must set TRUSTED_PROXIES for the reverse proxy in front of Zenstier."
    );
  }
  return `Access from your IP address (${shown}) is not allowed for this ${what}.`;
}

/**
 * Parses an optional "only from these addresses" list for an API or
 * enrollment token. Refused while the server cannot verify client addresses
 * (no TRUSTED_PROXIES): such a token would work from nowhere.
 */
export function parseAddressRestriction(
  raw: string | string[] | undefined,
  max: number,
): string[] {
  const { entries, errors } = parseCidrList(raw ?? "", max);
  if (errors.length) throw new Error(`Allowed addresses: ${errors.slice(0, 3).join("; ")}`);
  if (entries.length > 0 && !canVerifyClientAddress()) {
    throw new Error(
      "This server cannot verify client addresses because TRUSTED_PROXIES is not set, so an address-restricted token would work from nowhere.",
    );
  }
  return entries;
}

/** The server-wide BLOCKED_IPS check. Applies to every entry point. */
export function checkInstanceBlocklist(address: ClientAddress): AccessVerdict {
  const verdict = evaluateIpAccess(address, { blocklist: env.BLOCKED_IPS });
  return verdict.allowed ? verdict : { ...verdict, scope: "instance" };
}

/**
 * The full decision for a member or token acting in a team: the server
 * blocklist first, then the team's blocklist and allowlist.
 */
export function checkTeamIpAccess(
  team: { ipAllowlist: readonly string[]; ipBlocklist: readonly string[] },
  address: ClientAddress,
): AccessVerdict {
  const instance = checkInstanceBlocklist(address);
  if (!instance.allowed) return instance;
  const verdict = evaluateIpAccess(address, {
    allowlist: team.ipAllowlist,
    blocklist: team.ipBlocklist,
  });
  return verdict.allowed ? verdict : { ...verdict, scope: "team" };
}

/** At most one audit row per principal, address and list in this window. */
const DENIAL_AUDIT_WINDOW_MS = 10 * 60_000;

/**
 * Records a refusal. Logged every time, audited at most once per window for
 * the same team, principal, address and reason, so a script retrying in a
 * loop (or an open tab reconnecting its event stream) cannot flood the log.
 */
export async function recordIpDenial(input: {
  teamId: string | null;
  userId: string | null;
  address: ClientAddress;
  reason: IpDenyReason;
  scope: IpDenyScope;
  via: "dashboard" | "api" | "enrollment";
  /** API token or enrollment token id, when one was used. */
  tokenId?: string;
  tokenName?: string;
  userAgent?: string | null;
}): Promise<void> {
  const ip = input.address.ip ?? "unknown";
  log.warn("access denied by ip restriction", {
    teamId: input.teamId,
    userId: input.userId,
    ip,
    trusted: input.address.trusted,
    reason: input.reason,
    scope: input.scope,
    via: input.via,
    tokenId: input.tokenId,
  });
  if (!input.teamId) return;

  const principal = input.tokenId ?? input.userId ?? "anon";
  const key = `audit:ipdeny:${input.teamId}:${principal}:${ip}:${input.scope}:${input.reason}`;
  // Fails closed (returns a wait) when Redis is down, which here means "do
  // not write": losing a duplicate audit row beats flooding the table.
  if ((await consumeRateLimit(key, 1, DENIAL_AUDIT_WINDOW_MS)) > 0) return;

  const metadata: Prisma.InputJsonObject = {
    ip,
    verified: input.address.trusted,
    reason: input.reason,
    scope: input.scope,
    via: input.via,
    ...(input.tokenName ? { tokenName: input.tokenName } : {}),
  };
  try {
    await prisma.auditLog.create({
      data: {
        teamId: input.teamId,
        userId: input.userId,
        action: AuditAction.ACCESS_DENIED_IP,
        targetType: input.via === "api" ? "api_token" : input.via === "enrollment" ? "enrollment_token" : "team",
        targetId: input.tokenId ?? input.teamId,
        metadata,
        ipAddress: input.address.ip,
        userAgent: input.userAgent?.slice(0, 512) ?? null,
      },
    });
  } catch (err) {
    log.error("could not audit ip denial", { error: String(err) });
  }
}
