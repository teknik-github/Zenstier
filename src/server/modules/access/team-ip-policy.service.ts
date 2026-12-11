import "server-only";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { canVerifyClientAddress } from "@/server/infrastructure/net/client-ip";
import { evaluateIpAccess, parseCidrList, type ClientAddress } from "@/lib/ip";

const log = logger.child({ module: "access" });

/** Per list. Matching is linear, and a team needing more wants a VPN. */
export const MAX_TEAM_IP_ENTRIES = 200;

export class AccessPolicyError extends Error {
  constructor(
    message: string,
    /** Set when ticking the lockout confirmation would let the save through. */
    readonly needsConfirmation = false,
  ) {
    super(message);
    this.name = "AccessPolicyError";
  }
}

export interface TeamIpPolicy {
  allowlist: string[];
  blocklist: string[];
}

export async function getTeamIpPolicy(teamId: string): Promise<TeamIpPolicy> {
  const team = await prisma.team.findUniqueOrThrow({
    where: { id: teamId },
    select: { ipAllowlist: true, ipBlocklist: true },
  });
  return { allowlist: team.ipAllowlist, blocklist: team.ipBlocklist };
}

/** Parses one list as entered in the settings form; throws on any bad entry. */
export function parseTeamIpList(raw: string | readonly string[], label: string): string[] {
  const { entries, errors } = parseCidrList(raw, MAX_TEAM_IP_ENTRIES);
  if (errors.length) throw new AccessPolicyError(`${label}: ${errors.slice(0, 3).join("; ")}`);
  return entries;
}

/**
 * Saves the team's allowlist and blocklist.
 *
 * Refuses a change that would shut the saver out of the team they are
 * editing, unless they confirm it explicitly: an allowlist that does not
 * contain their current address, or a blocklist that does. An allowlist
 * cannot be saved at all while the server cannot verify addresses
 * (TRUSTED_PROXIES unset), since it would then admit nobody.
 */
export async function updateTeamIpPolicy(
  actor: { userId: string; teamId: string },
  input: { allowlist: string | string[]; blocklist: string | string[]; confirmLockout: boolean },
  saver: ClientAddress,
): Promise<TeamIpPolicy> {
  const allowlist = parseTeamIpList(input.allowlist, "Allowed addresses");
  const blocklist = parseTeamIpList(input.blocklist, "Blocked addresses");

  if (allowlist.length > 0 && !canVerifyClientAddress()) {
    throw new AccessPolicyError(
      "This server cannot verify client addresses because TRUSTED_PROXIES is not set, so an allowlist would admit nobody. " +
        "Ask the server administrator to configure the reverse proxy first (see INSTALL.md).",
    );
  }

  const verdict = evaluateIpAccess(saver, { allowlist, blocklist });
  if (!verdict.allowed && !input.confirmLockout) {
    const ip = saver.ip ?? "unknown";
    const why =
      verdict.reason === "blocked"
        ? `the blocklist contains your current address (${ip})`
        : verdict.reason === "unverified"
          ? `your current address (${ip}) cannot be verified`
          : `the allowlist does not include your current address (${ip})`;
    throw new AccessPolicyError(
      `Saving would lock you out of this team: ${why}. Tick the confirmation to save anyway; ` +
        "recovery then needs `pnpm access:reset` on the server.",
      true,
    );
  }

  const previous = await getTeamIpPolicy(actor.teamId);
  await prisma.$transaction([
    prisma.team.update({
      where: { id: actor.teamId },
      data: { ipAllowlist: allowlist, ipBlocklist: blocklist },
    }),
    prisma.auditLog.create({
      data: {
        userId: actor.userId,
        teamId: actor.teamId,
        action: AuditAction.TEAM_IP_POLICY_UPDATED,
        targetType: "team",
        targetId: actor.teamId,
        metadata: {
          allowlist,
          blocklist,
          previousAllowlist: previous.allowlist,
          previousBlocklist: previous.blocklist,
          ...(verdict.allowed ? {} : { confirmedLockout: true }),
        },
        ipAddress: saver.ip,
      },
    }),
  ]);
  log.info("team ip policy updated", {
    teamId: actor.teamId,
    userId: actor.userId,
    allow: allowlist.length,
    block: blocklist.length,
  });
  return { allowlist, blocklist };
}

/**
 * Break-glass: clears both lists of a team, for `pnpm access:reset`. Only
 * someone with a shell on the server can run it, which is the point.
 */
export async function resetTeamIpPolicy(slug: string): Promise<{
  teamId: string;
  name: string;
  previous: TeamIpPolicy;
}> {
  const team = await prisma.team.findUnique({
    where: { slug },
    select: { id: true, name: true, ipAllowlist: true, ipBlocklist: true },
  });
  if (!team) throw new AccessPolicyError(`No team with the identifier "${slug}"`);

  const previous = { allowlist: team.ipAllowlist, blocklist: team.ipBlocklist };
  await prisma.$transaction([
    prisma.team.update({
      where: { id: team.id },
      data: { ipAllowlist: [], ipBlocklist: [] },
    }),
    prisma.auditLog.create({
      data: {
        teamId: team.id,
        action: AuditAction.TEAM_IP_POLICY_RESET,
        targetType: "team",
        targetId: team.id,
        metadata: {
          via: "cli",
          allowlist: [],
          blocklist: [],
          previousAllowlist: previous.allowlist,
          previousBlocklist: previous.blocklist,
        },
      },
    }),
  ]);
  return { teamId: team.id, name: team.name, previous };
}
