import "server-only";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { activeIgnore, isIgnoreActive } from "@/lib/vuln/match";
import { SEVERITY_RANK, type VulnSeverity } from "@/lib/vuln/severity";
import type { Permission } from "@/server/modules/teams/permissions";

/**
 * Reading and managing vulnerability findings. Everything is scoped by the
 * team: device ids from the client are re-resolved against it, and an
 * advisory id only names public data.
 */

const log = logger.child({ module: "vulnerabilities" });

export class VulnError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VulnError";
  }
}

/** OSV ids: UBUNTU-CVE-2024-1234, USN-7000-1, ALSA-2024:1234, GHSA-xxxx-xxxx-xxxx. */
const OSV_ID = /^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9.:_-]{1,100}$/;

/** Most open findings loaded for one view. */
const MAX_FINDINGS = 20_000;

export interface FindingRow {
  id: string;
  deviceRowId: string;
  deviceId: string;
  deviceName: string;
  advisoryId: string;
  severity: VulnSeverity;
  score: number | null;
  summary: string;
  cves: string[];
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  binaryPackages: string[];
  firstSeenAt: Date;
  ignored: { id: string; teamWide: boolean; reason: string; expiresAt: Date | null } | null;
}

/** Open findings in the team (optionally one device), with ignores applied. */
export async function loadTeamFindings(
  teamId: string,
  opts: { deviceRowId?: string; now?: Date } = {},
): Promise<{ rows: FindingRow[]; capped: boolean }> {
  const now = opts.now ?? new Date();
  const [findings, ignores] = await Promise.all([
    prisma.vulnFinding.findMany({
      where: {
        teamId,
        resolvedAt: null,
        device: { teamId },
        ...(opts.deviceRowId ? { deviceId: opts.deviceRowId } : {}),
      },
      take: MAX_FINDINGS + 1,
      orderBy: { firstSeenAt: "desc" },
      select: {
        id: true,
        advisoryId: true,
        packageName: true,
        installedVersion: true,
        fixedVersion: true,
        binaryPackages: true,
        firstSeenAt: true,
        device: { select: { id: true, deviceId: true, name: true } },
        advisory: { select: { severity: true, score: true, summary: true, aliases: true } },
      },
    }),
    prisma.vulnIgnore.findMany({
      where: { teamId },
      select: { id: true, advisoryId: true, deviceId: true, expiresAt: true, reason: true },
    }),
  ]);
  const rows = findings.slice(0, MAX_FINDINGS).map((f) => {
    const ig = activeIgnore(ignores, f.advisoryId, f.device.id, now);
    return {
      id: f.id,
      deviceRowId: f.device.id,
      deviceId: f.device.deviceId,
      deviceName: f.device.name,
      advisoryId: f.advisoryId,
      severity: f.advisory.severity as VulnSeverity,
      score: f.advisory.score,
      summary: f.advisory.summary,
      cves: f.advisory.aliases.filter((a) => a.startsWith("CVE-")),
      packageName: f.packageName,
      installedVersion: f.installedVersion,
      fixedVersion: f.fixedVersion,
      binaryPackages: f.binaryPackages,
      firstSeenAt: f.firstSeenAt,
      ignored: ig ? { id: ig.id, teamWide: ig.deviceId === null, reason: ig.reason, expiresAt: ig.expiresAt } : null,
    };
  });
  rows.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      (b.score ?? -1) - (a.score ?? -1) ||
      a.advisoryId.localeCompare(b.advisoryId) ||
      a.deviceName.localeCompare(b.deviceName),
  );
  return { rows, capped: findings.length > MAX_FINDINGS };
}

export function listScanStates(teamId: string) {
  return prisma.deviceVulnScan.findMany({
    where: { device: { teamId } },
    select: {
      deviceId: true,
      status: true,
      ecosystem: true,
      error: true,
      scannedAt: true,
      packagesScanned: true,
      packagesTotal: true,
      requestedAt: true,
    },
  });
}

/** Active and not-yet-pruned ignores in the team, newest first. */
export async function listIgnores(teamId: string, now = new Date()) {
  const rows = await prisma.vulnIgnore.findMany({
    where: { teamId },
    orderBy: { createdAt: "desc" },
    take: 500,
    include: {
      device: { select: { name: true, deviceId: true } },
      createdBy: { select: { email: true } },
    },
  });
  return rows.map((r) => ({ ...r, active: isIgnoreActive(r, now) }));
}

async function memberCan(userId: string, teamId: string, permission: Permission): Promise<boolean> {
  const m = await prisma.teamMember.findFirst({
    where: { userId, teamId },
    select: { role: { select: { permissions: true } } },
  });
  return Boolean(m?.role.permissions.includes(permission));
}

/**
 * Accepts the risk of an advisory on one device or team-wide. Replaces an
 * earlier ignore with the same scope. The caller's permission is checked
 * here as well as in the action, since an ignore silences alerts.
 */
export async function ignoreAdvisory(
  userId: string,
  teamId: string,
  input: { advisoryId: string; deviceId?: string | null; reason: string; expiresAt?: Date | null },
  now = new Date(),
) {
  if (!(await memberCan(userId, teamId, "vuln:manage"))) {
    throw new VulnError("You do not have permission to ignore advisories");
  }
  const reason = input.reason.trim();
  if (reason.length < 3) throw new VulnError("Give a reason for accepting the risk");
  if (input.expiresAt && input.expiresAt.getTime() <= now.getTime()) {
    throw new VulnError("The expiry must be in the future");
  }
  // An advisory not seen yet may be ignored ahead of time (it names public
  // data, nothing team-owned), as long as it looks like an OSV id.
  const advisoryId = input.advisoryId.trim();
  if (!OSV_ID.test(advisoryId)) throw new VulnError("That is not an advisory id");
  const advisory = { id: advisoryId };
  const device = input.deviceId
    ? await prisma.device.findFirst({ where: { teamId, deviceId: input.deviceId }, select: { id: true, name: true } })
    : null;
  if (input.deviceId && !device) throw new VulnError("Device not found in this team");

  const ignore = await prisma.$transaction(async (tx) => {
    await tx.vulnIgnore.deleteMany({ where: { teamId, advisoryId: advisory.id, deviceId: device?.id ?? null } });
    const created = await tx.vulnIgnore.create({
      data: {
        teamId,
        advisoryId: advisory.id,
        deviceId: device?.id ?? null,
        reason: reason.slice(0, 500),
        expiresAt: input.expiresAt ?? null,
        createdById: userId,
      },
    });
    await tx.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.VULN_IGNORED,
        targetType: "vuln_ignore",
        targetId: created.id,
        metadata: {
          advisoryId: advisory.id,
          device: device?.name ?? null,
          reason: created.reason,
          expiresAt: created.expiresAt?.toISOString() ?? null,
        },
      },
    });
    return created;
  });
  log.info("advisory ignored", { advisory: advisory.id, teamWide: !device });
  return ignore;
}

export async function removeIgnore(userId: string, teamId: string, ignoreId: string) {
  if (!(await memberCan(userId, teamId, "vuln:manage"))) {
    throw new VulnError("You do not have permission to change ignored advisories");
  }
  const ignore = await prisma.vulnIgnore.findFirst({
    where: { id: ignoreId, teamId },
    include: { device: { select: { name: true } } },
  });
  if (!ignore) throw new VulnError("Ignore not found");
  await prisma.$transaction([
    prisma.vulnIgnore.delete({ where: { id: ignore.id } }),
    prisma.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.VULN_IGNORE_REMOVED,
        targetType: "vuln_ignore",
        targetId: ignore.id,
        metadata: { advisoryId: ignore.advisoryId, device: ignore.device?.name ?? null, reason: ignore.reason },
      },
    }),
  ]);
}

/** Asks the worker to scan a device on its next tick, bypassing caches. */
export async function requestRescan(userId: string, teamId: string, publicDeviceId: string) {
  if (!(await memberCan(userId, teamId, "vuln:manage"))) {
    throw new VulnError("You do not have permission to request scans");
  }
  const device = await prisma.device.findFirst({ where: { teamId, deviceId: publicDeviceId }, select: { id: true } });
  if (!device) throw new VulnError("Device not found in this team");
  // No row yet means the first scan is already due.
  await prisma.deviceVulnScan.updateMany({ where: { deviceId: device.id }, data: { requestedAt: new Date() } });
}

/**
 * The installed binary packages to upgrade per device for open, unignored
 * findings that have a fixed version, optionally limited to devices and one
 * advisory. Team-scoped.
 */
export async function upgradeTargets(
  teamId: string,
  filter: { deviceIds?: string[]; advisoryId?: string | null },
  now = new Date(),
): Promise<{ deviceId: string; packages: string[] }[]> {
  const { rows } = await loadTeamFindings(teamId, { now });
  const wanted = filter.deviceIds?.length ? new Set(filter.deviceIds) : null;
  const byDevice = new Map<string, Set<string>>();
  for (const r of rows) {
    if (!r.fixedVersion || r.ignored) continue;
    if (wanted && !wanted.has(r.deviceId)) continue;
    if (filter.advisoryId && r.advisoryId !== filter.advisoryId) continue;
    const set = byDevice.get(r.deviceId) ?? new Set<string>();
    for (const b of r.binaryPackages.length ? r.binaryPackages : [r.packageName]) set.add(b);
    byDevice.set(r.deviceId, set);
  }
  return [...byDevice].map(([deviceId, set]) => ({ deviceId, packages: [...set].sort() }));
}

/** "Upgrade affected packages": the patches module's dispatch path. */
export async function upgradeVulnerablePackages(
  userId: string,
  teamId: string,
  filter: { deviceIds?: string[]; advisoryId?: string | null },
) {
  const targets = await upgradeTargets(teamId, filter);
  if (targets.length === 0) throw new VulnError("No open findings with a fixed version to upgrade");
  const { dispatchPackageUpgrade } = await import("@/server/modules/patches/patch.service");
  return dispatchPackageUpgrade(userId, teamId, targets);
}
