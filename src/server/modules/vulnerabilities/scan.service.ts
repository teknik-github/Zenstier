import "server-only";
import { createHash } from "node:crypto";
import { Prisma } from "@/generated/prisma/client";
import { AlertMetric, VulnScanStatus } from "@/generated/prisma/enums";
import { env } from "@/server/config/env";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { fireDeviceEventAlert } from "@/server/modules/alerts/alert.service";
import {
  isPartialInventory,
  osvEcosystem,
  queryKeys,
  type InventoryPackage,
  type QueryKey,
} from "@/lib/vuln/ecosystem";
import {
  activeIgnore,
  atOrAbove,
  computeFindings,
  diffFindings,
  vulnAlertDetail,
  type AdvisoryLite,
  type ComputedFinding,
} from "@/lib/vuln/match";
import { summariseAdvisory, type CompactAffected, type VulnSeverity } from "@/lib/vuln/severity";
import { getVuln, queryBatch, type OsvVulnRef } from "./osv-client";

/**
 * Vulnerability scanning: matches each device's package inventory against
 * OSV advisories. Driven by the worker's `vuln_scan` timer.
 *
 * A device is scanned when new facts arrive whose inventory differs from the
 * last scan, when it was last scanned more than a day ago (so advisories
 * published since reach unchanged inventories), after a failure, or when a
 * member asks for a rescan. Lookups are cached across teams: advisory data is
 * public, findings are team-owned.
 */

const log = logger.child({ module: "vuln-scan" });

/** OSV answers for (ecosystem, name, version) are reused this long. */
export const QUERY_TTL_MS = 24 * 60 * 60_000;
/** Unchanged inventories are re-checked this often. */
export const RESCAN_MS = 24 * 60 * 60_000;
/** A failed scan is retried after this long. */
const FAILED_RETRY_MS = 30 * 60_000;
/** Advisory details are re-fetched at least this often even if unmodified. */
const ADVISORY_MAX_AGE_MS = 30 * 24 * 60 * 60_000;
/** Resolved findings and stale cache rows are kept this long. */
const RETENTION_MS = 90 * 24 * 60 * 60_000;
const DEVICES_PER_TICK = 25;
const TICK_BUDGET_MS = 4 * 60_000;
const DETAIL_CONCURRENCY = 8;

export type ScanOutcome = "ok" | "partial" | "unchanged" | "unsupported" | "failed" | "skipped";

let running = false;

/** The worker's timer job. Skips a tick while the previous one still runs. */
export async function runVulnScan(now = new Date()): Promise<Record<ScanOutcome, number>> {
  const counts: Record<ScanOutcome, number> = { ok: 0, partial: 0, unchanged: 0, unsupported: 0, failed: 0, skipped: 0 };
  if (!env.VULN_SCAN_ENABLED || running) return counts;
  running = true;
  const started = Date.now();
  try {
    const due = await dueDevices(now);
    for (const id of due) {
      if (Date.now() - started > TICK_BUDGET_MS) break;
      counts[await scanDevice(id, now)]++;
    }
    await pruneVulnData(now);
    if (due.length) log.info("vulnerability scan tick", counts);
    return counts;
  } finally {
    running = false;
  }
}

async function dueDevices(now: Date): Promise<string[]> {
  const stale = new Date(now.getTime() - RESCAN_MS);
  const failed = new Date(now.getTime() - FAILED_RETRY_MS);
  const rows = await prisma.$queryRaw<{ id: string }[]>`
    SELECT d.id
    FROM devices d
    JOIN device_facts f ON f.device_id = d.id
    LEFT JOIN device_vuln_scans s ON s.device_id = d.id
    WHERE f.collected_at IS NOT NULL
      AND (
        s.device_id IS NULL
        OR s.requested_at IS NOT NULL
        OR s.facts_collected_at IS NULL
        OR f.collected_at > s.facts_collected_at
        OR (s.status = 'FAILED' AND s.scanned_at < ${failed})
        OR (s.status <> 'FAILED' AND s.scanned_at < ${stale})
      )
    ORDER BY s.requested_at DESC NULLS LAST, s.scanned_at ASC NULLS FIRST
    LIMIT ${DEVICES_PER_TICK}`;
  return rows.map((r) => r.id);
}

function inventoryPackages(value: unknown): InventoryPackage[] {
  if (!Array.isArray(value)) return [];
  const out: InventoryPackage[] = [];
  for (const p of value) {
    if (!p || typeof p !== "object") continue;
    const { name, version, source, source_version } = p as Record<string, unknown>;
    if (typeof name !== "string" || typeof version !== "string") continue;
    out.push({
      name,
      version,
      ...(typeof source === "string" ? { source } : {}),
      ...(typeof source_version === "string" ? { source_version } : {}),
    });
  }
  return out;
}

function hashInventory(ecosystem: string, keys: readonly QueryKey[]): string {
  const h = createHash("sha256").update(ecosystem);
  for (const k of keys) h.update(`\n${k.name}\u0000${k.version}`);
  return h.digest("hex");
}

/** Scans one device (row id). Never throws: a failure is recorded on the scan. */
export async function scanDevice(id: string, now = new Date()): Promise<ScanOutcome> {
  const device = await prisma.device.findUnique({
    where: { id },
    select: {
      id: true,
      teamId: true,
      name: true,
      osName: true,
      osVersion: true,
      facts: { select: { packages: true, packagesTotal: true, packageManager: true, collectedAt: true } },
      vulnScan: true,
    },
  });
  const facts = device?.facts;
  if (!device || !facts?.collectedAt) return "skipped";
  const prev = device.vulnScan;
  const base = { factsCollectedAt: facts.collectedAt, requestedAt: null, packagesTotal: facts.packagesTotal };

  const eco = osvEcosystem(device.osName, device.osVersion, facts.packageManager);
  if (!eco.ok) {
    await saveScan(device.id, { ...base, status: VulnScanStatus.UNSUPPORTED, ecosystem: null, error: eco.reason, scannedAt: now, packagesScanned: 0, inventoryHash: null });
    return "unsupported";
  }

  const packages = inventoryPackages(facts.packages);
  const keys = queryKeys(eco.kind, packages);
  const partial = isPartialInventory({ packagesTotal: facts.packagesTotal, packages });
  const hash = hashInventory(eco.ecosystem, keys);
  const forced = Boolean(prev?.requestedAt);
  if (
    prev &&
    !forced &&
    prev.inventoryHash === hash &&
    (prev.status === VulnScanStatus.OK || prev.status === VulnScanStatus.PARTIAL) &&
    now.getTime() - prev.scannedAt.getTime() < RESCAN_MS
  ) {
    await prisma.deviceVulnScan.update({ where: { deviceId: device.id }, data: { factsCollectedAt: facts.collectedAt } });
    return "unchanged";
  }

  try {
    const refs = await lookupPackages(eco.ecosystem, keys, now, forced);
    const modified = new Map<string, string | null>();
    for (const list of refs.values()) for (const r of list) modified.set(r.id, r.modified);
    const advisories = await loadAdvisories(modified, now);

    const scanned = keys.map((k) => ({ ...k, vulnIds: (refs.get(keyId(k)) ?? []).map((r) => r.id) }));
    const computed = computeFindings(eco.ecosystem, eco.kind, scanned, advisories);
    const open = await prisma.vulnFinding.findMany({
      where: { deviceId: device.id, resolvedAt: null },
      select: { id: true, advisoryId: true, packageName: true, installedVersion: true, fixedVersion: true, binaryPackages: true },
    });
    const diff = diffFindings(open, computed, { partial, scannedPackages: new Set(keys.map((k) => k.name)) });

    const openById = new Map(open.map((f) => [f.id, f]));
    const changed = diff.kept.filter(({ id: fid, finding: f }) => {
      const o = openById.get(fid)!;
      return o.installedVersion !== f.installedVersion || o.fixedVersion !== f.fixedVersion || o.binaryPackages.join(",") !== f.binaries.join(",");
    });
    const writes: Prisma.PrismaPromise<unknown>[] = [
      ...diff.created.map((f) =>
        prisma.vulnFinding.upsert({
          where: { deviceId_advisoryId_packageName: { deviceId: device.id, advisoryId: f.advisoryId, packageName: f.packageName } },
          create: { teamId: device.teamId, deviceId: device.id, ...findingData(f), firstSeenAt: now, lastSeenAt: now },
          // Reappearing after it was resolved (a downgrade): new again.
          update: { ...findingData(f), teamId: device.teamId, firstSeenAt: now, lastSeenAt: now, resolvedAt: null },
        }),
      ),
      ...changed.map(({ id: fid, finding: f }) =>
        prisma.vulnFinding.update({ where: { id: fid }, data: findingData(f) }),
      ),
    ];
    if (diff.kept.length) {
      writes.push(prisma.vulnFinding.updateMany({ where: { id: { in: diff.kept.map((k) => k.id) } }, data: { lastSeenAt: now } }));
    }
    if (diff.resolved.length) {
      writes.push(prisma.vulnFinding.updateMany({ where: { id: { in: diff.resolved }, resolvedAt: null }, data: { resolvedAt: now } }));
    }
    for (let i = 0; i < writes.length; i += 500) {
      await prisma.$transaction(writes.slice(i, i + 500));
    }

    // The first successful scan is the baseline, and so is the first in a new
    // ecosystem (a release upgrade): everything would look new.
    const alerting = Boolean(prev?.baselined && prev.ecosystem === eco.ecosystem);
    await saveScan(device.id, {
      ...base,
      status: partial ? VulnScanStatus.PARTIAL : VulnScanStatus.OK,
      ecosystem: eco.ecosystem,
      error: null,
      scannedAt: now,
      packagesScanned: packages.length,
      inventoryHash: hash,
      baselined: true,
    });
    if (alerting && diff.created.length) await alertNewFindings(device, diff.created, now);
    return partial ? "partial" : "ok";
  } catch (err) {
    log.warn("vulnerability scan failed", { device: device.id, error: String(err) });
    await saveScan(device.id, {
      ...base,
      status: VulnScanStatus.FAILED,
      ecosystem: eco.ecosystem,
      error: (err instanceof Error ? err.message : String(err)).slice(0, 300),
      scannedAt: now,
      packagesScanned: prev?.packagesScanned ?? 0,
      // Keep the previous hash so a recovered scan is not skipped as unchanged.
      inventoryHash: prev?.inventoryHash ?? null,
    });
    return "failed";
  }
}

function findingData(f: ComputedFinding) {
  return {
    advisoryId: f.advisoryId,
    packageName: f.packageName,
    installedVersion: f.installedVersion,
    fixedVersion: f.fixedVersion,
    binaryPackages: f.binaries,
  };
}

type ScanData = Omit<Prisma.DeviceVulnScanUncheckedCreateInput, "deviceId">;

function saveScan(deviceId: string, data: ScanData) {
  return prisma.deviceVulnScan.upsert({ where: { deviceId }, create: { deviceId, ...data }, update: data });
}

const keyId = (k: { name: string; version: string }) => `${k.name}\u0000${k.version}`;

/** OSV results for each key, from the shared cache or a fresh querybatch. */
async function lookupPackages(
  ecosystem: string,
  keys: readonly QueryKey[],
  now: Date,
  fresh: boolean,
): Promise<Map<string, OsvVulnRef[]>> {
  const out = new Map<string, OsvVulnRef[]>();
  if (!fresh) {
    const since = new Date(now.getTime() - QUERY_TTL_MS);
    const names = [...new Set(keys.map((k) => k.name))];
    for (let i = 0; i < names.length; i += 2000) {
      const rows = await prisma.vulnPackageQuery.findMany({
        where: { ecosystem, name: { in: names.slice(i, i + 2000) }, fetchedAt: { gt: since } },
        select: { name: true, version: true, vulns: true },
      });
      for (const r of rows) out.set(keyId(r), refsFrom(r.vulns));
    }
  }
  const missing = keys.filter((k) => !out.has(keyId(k)));
  if (missing.length === 0) return out;

  const results = await queryBatch(missing.map((k) => ({ ecosystem, name: k.name, version: k.version })));
  missing.forEach((k, i) => out.set(keyId(k), results[i] ?? []));
  for (let i = 0; i < missing.length; i += 1000) {
    const chunk = missing.slice(i, i + 1000);
    await prisma.$executeRaw`
      INSERT INTO vuln_package_queries (ecosystem, name, version, vulns, fetched_at)
      SELECT ${ecosystem}, t.n, t.v, t.j::jsonb, ${now}
      FROM unnest(${chunk.map((k) => k.name)}::text[], ${chunk.map((k) => k.version)}::text[], ${chunk.map((k) => JSON.stringify(out.get(keyId(k)) ?? []))}::text[]) AS t(n, v, j)
      ON CONFLICT (ecosystem, name, version) DO UPDATE SET vulns = EXCLUDED.vulns, fetched_at = EXCLUDED.fetched_at`;
  }
  return out;
}

function refsFrom(value: unknown): OsvVulnRef[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((v) =>
    v && typeof v === "object" && typeof (v as OsvVulnRef).id === "string"
      ? [{ id: (v as OsvVulnRef).id, modified: (v as OsvVulnRef).modified ?? null }]
      : [],
  );
}

function cvesOf(aliases: readonly string[]): string[] {
  return aliases.filter((a) => /^CVE-\d{4}-\d{4,}$/.test(a));
}

/**
 * Advisory details for these ids: cached rows that are current, the rest
 * fetched (bounded concurrency) and cached. A record OSV no longer serves is
 * cached as an empty placeholder so findings still have their advisory row.
 */
async function loadAdvisories(modified: ReadonlyMap<string, string | null>, now: Date): Promise<Map<string, AdvisoryLite>> {
  const ids = [...modified.keys()];
  const out = new Map<string, AdvisoryLite>();
  const stale: string[] = [];
  for (let i = 0; i < ids.length; i += 2000) {
    const rows = await prisma.vulnAdvisory.findMany({
      where: { id: { in: ids.slice(i, i + 2000) } },
      select: { id: true, aliases: true, affected: true, modifiedAt: true, fetchedAt: true },
    });
    const byId = new Map(rows.map((r) => [r.id, r]));
    for (const id of ids.slice(i, i + 2000)) {
      const row = byId.get(id);
      const mod = modified.get(id);
      const outdated =
        !row ||
        now.getTime() - row.fetchedAt.getTime() > ADVISORY_MAX_AGE_MS ||
        (mod && (!row.modifiedAt || row.modifiedAt.getTime() < Date.parse(mod)));
      if (outdated) stale.push(id);
      if (row) out.set(id, { id, cves: cvesOf(row.aliases), affected: row.affected as unknown as CompactAffected[] });
    }
  }

  let next = 0;
  const worker = async () => {
    while (next < stale.length) {
      const id = stale[next++]!;
      const record = await getVuln(id);
      const s = record ? summariseAdvisory(record) : null;
      const data = {
        aliases: s?.aliases ?? [],
        summary: s?.summary ?? "",
        severity: (s?.severity ?? "UNKNOWN") as VulnSeverity,
        score: s?.score ?? null,
        affected: (s?.affected ?? []) as unknown as Prisma.InputJsonValue,
        publishedAt: s?.publishedAt ? new Date(s.publishedAt) : null,
        modifiedAt: s?.modifiedAt ? new Date(s.modifiedAt) : null,
        fetchedAt: now,
      };
      await prisma.vulnAdvisory.upsert({ where: { id }, create: { id, ...data }, update: data });
      out.set(id, { id, cves: s?.cves ?? [], affected: s?.affected ?? [] });
    }
  };
  await Promise.all(Array.from({ length: Math.min(DETAIL_CONCURRENCY, stale.length) }, worker));
  return out;
}

/**
 * One notification per device and scan for each enabled VULNERABILITY rule,
 * naming the new findings at or above that rule's threshold. Ignored
 * advisories never alert.
 */
async function alertNewFindings(
  device: { id: string; teamId: string; name: string },
  created: readonly ComputedFinding[],
  now: Date,
) {
  const [ignores, advisories] = await Promise.all([
    prisma.vulnIgnore.findMany({
      where: { teamId: device.teamId, OR: [{ deviceId: null }, { deviceId: device.id }] },
      select: { id: true, advisoryId: true, deviceId: true, expiresAt: true },
    }),
    prisma.vulnAdvisory.findMany({
      where: { id: { in: [...new Set(created.map((f) => f.advisoryId))] } },
      select: { id: true, aliases: true, severity: true },
    }),
  ]);
  const adv = new Map(advisories.map((a) => [a.id, a]));
  const candidates = created
    .filter((f) => !activeIgnore(ignores, f.advisoryId, device.id, now))
    .map((f) => ({
      advisoryId: f.advisoryId,
      cves: cvesOf(adv.get(f.advisoryId)?.aliases ?? []),
      packageName: f.packageName,
      severity: (adv.get(f.advisoryId)?.severity ?? "UNKNOWN") as VulnSeverity,
    }));
  if (candidates.length === 0) return;
  const dedupeKey = createHash("sha256")
    .update(candidates.map((c) => `${c.advisoryId}:${c.packageName}`).sort().join("\n"))
    .digest("hex")
    .slice(0, 32);
  try {
    await fireDeviceEventAlert({
      teamId: device.teamId,
      metric: AlertMetric.VULNERABILITY,
      device: { id: device.id, name: device.name },
      detail: vulnAlertDetail(device.name, candidates),
      dedupeKey,
      metadata: { findings: candidates.length },
      at: now,
      detailFor: (rule) => {
        const hits = atOrAbove(candidates, rule.threshold);
        return hits.length ? vulnAlertDetail(device.name, hits) : null;
      },
    });
  } catch (err) {
    log.error("vulnerability alert failed", { device: device.id, error: String(err) });
  }
}

/** Drops resolved findings, lapsed ignores and cache rows past retention. */
async function pruneVulnData(now: Date) {
  const before = new Date(now.getTime() - RETENTION_MS);
  await prisma.vulnFinding.deleteMany({ where: { resolvedAt: { lt: before } } });
  await prisma.vulnIgnore.deleteMany({ where: { expiresAt: { lt: before } } });
  await prisma.vulnPackageQuery.deleteMany({ where: { fetchedAt: { lt: new Date(now.getTime() - 7 * 24 * 60 * 60_000) } } });
  // Advisories no finding refers to any more.
  await prisma.vulnAdvisory.deleteMany({ where: { fetchedAt: { lt: before }, findings: { none: {} } } });
}
