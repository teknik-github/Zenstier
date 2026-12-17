import Link from "next/link";
import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { env } from "@/server/config/env";
import {
  listIgnores,
  listScanStates,
  loadTeamFindings,
  type FindingRow,
} from "@/server/modules/vulnerabilities/vuln.service";
import { SEVERITY_RANK, VULN_SEVERITIES, type VulnSeverity } from "@/lib/vuln/severity";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  IgnoreButton,
  RemoveIgnoreButton,
  ScanStatus,
  SeverityBadge,
  UpgradeButton,
} from "@/components/vulnerabilities/vuln-ui";
import { osvUrl, utc } from "@/lib/vuln/format";

/** Rows rendered per view; the counts above always cover everything. */
const MAX_ROWS = 300;

type View = "advisory" | "device";
type Fix = "any" | "yes" | "no";
type Ignored = "hide" | "show" | "only";

function one(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

function pick<T extends string>(value: string | undefined, allowed: readonly T[], fallback: T): T {
  return allowed.includes(value as T) ? (value as T) : fallback;
}

export default async function VulnerabilitiesPage({
  searchParams,
}: {
  searchParams: Promise<{ [key: string]: string | string[] | undefined }>;
}) {
  const ctx = await requirePermissionPage("device:read");
  const sp = await searchParams;
  const view = pick<View>(one(sp.view), ["advisory", "device"], "advisory");
  const minSeverity = pick<VulnSeverity | "ALL">(one(sp.severity), [...VULN_SEVERITIES, "ALL"], "ALL");
  const fix = pick<Fix>(one(sp.fix), ["any", "yes", "no"], "any");
  const ignored = pick<Ignored>(one(sp.ignored), ["hide", "show", "only"], "hide");
  const canManage = ctx.can("vuln:manage");
  const canPatch = ctx.can("device:patch");

  const [{ rows, capped }, scans, ignores, devices] = await Promise.all([
    loadTeamFindings(ctx.team.id),
    listScanStates(ctx.team.id),
    listIgnores(ctx.team.id),
    prisma.device.findMany({ where: { teamId: ctx.team.id }, select: { id: true, deviceId: true, name: true } }),
  ]);

  // Counts: open and not ignored, whatever the filters.
  const open = rows.filter((r) => !r.ignored);
  const bySeverity = new Map<VulnSeverity, number>();
  for (const r of open) bySeverity.set(r.severity, (bySeverity.get(r.severity) ?? 0) + 1);
  const affectedDevices = new Set(open.map((r) => r.deviceRowId)).size;
  const fixable = open.filter((r) => r.fixedVersion).length;
  const scanCounts = new Map<string, number>();
  for (const s of scans) scanCounts.set(s.status, (scanCounts.get(s.status) ?? 0) + 1);
  const notScanned = devices.length - scans.length;

  const filtered = rows.filter((r) => {
    if (minSeverity === "UNKNOWN" ? r.severity !== "UNKNOWN" : minSeverity !== "ALL" && SEVERITY_RANK[r.severity] < SEVERITY_RANK[minSeverity]) {
      return false;
    }
    if (fix === "yes" && !r.fixedVersion) return false;
    if (fix === "no" && r.fixedVersion) return false;
    if (ignored === "hide" && r.ignored) return false;
    if (ignored === "only" && !r.ignored) return false;
    return true;
  });

  const href = (patch: Record<string, string>) => {
    const q = new URLSearchParams({ view, severity: minSeverity, fix, ignored, ...patch });
    return `/dashboard/vulnerabilities?${q.toString()}`;
  };

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Installed packages from each device&apos;s inventory, matched against
        public advisories from OSV (Ubuntu, Debian, AlmaLinux, Rocky Linux and
        Alpine). Only package names and versions are looked up; scans run in
        the worker after each inventory and once a day.
      </p>
      {!env.VULN_SCAN_ENABLED && (
        <p className="rounded-md bg-amber-500/10 px-3 py-2 text-sm text-amber-800 dark:text-amber-300">
          Scanning is turned off on this server (VULN_SCAN_ENABLED=false).
          Findings below are from earlier scans and are not being updated.
        </p>
      )}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
        {(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const).map((s) => (
          <Link key={s} href={href({ severity: s === "UNKNOWN" ? "UNKNOWN" : s })} className="rounded-lg border p-3 hover:bg-muted/50">
            <div className="text-2xl font-semibold tabular-nums">{bySeverity.get(s) ?? 0}</div>
            <div className="text-xs text-muted-foreground">{s.charAt(0) + s.slice(1).toLowerCase()}</div>
          </Link>
        ))}
        <div className="rounded-lg border p-3">
          <div className="text-2xl font-semibold tabular-nums">{fixable}</div>
          <div className="text-xs text-muted-foreground">with a fix available</div>
        </div>
        <div className="rounded-lg border p-3">
          <div className="text-2xl font-semibold tabular-nums">
            {affectedDevices}
            <span className="text-sm font-normal text-muted-foreground">/{devices.length}</span>
          </div>
          <div className="text-xs text-muted-foreground">devices affected</div>
        </div>
      </div>
      <p className="text-xs text-muted-foreground">
        Scans: {scanCounts.get("OK") ?? 0} complete
        {scanCounts.get("PARTIAL") ? ` · ${scanCounts.get("PARTIAL")} partial (inventory cut by the agent)` : ""}
        {scanCounts.get("UNSUPPORTED") ? ` · ${scanCounts.get("UNSUPPORTED")} on unsupported OS` : ""}
        {scanCounts.get("FAILED") ? ` · ${scanCounts.get("FAILED")} failed` : ""}
        {notScanned > 0 ? ` · ${notScanned} not scanned yet` : ""}
        {capped ? " · showing the most recent 20,000 findings" : ""}
      </p>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
        <FilterGroup
          label="View"
          current={view}
          options={[
            ["advisory", "By advisory"],
            ["device", "By device"],
          ]}
          href={(v) => href({ view: v })}
        />
        <FilterGroup
          label="Severity"
          current={minSeverity}
          options={[
            ["ALL", "All"],
            ["CRITICAL", "Critical"],
            ["HIGH", "High+"],
            ["MEDIUM", "Medium+"],
            ["LOW", "Low+"],
            ["UNKNOWN", "Unrated"],
          ]}
          href={(v) => href({ severity: v })}
        />
        <FilterGroup
          label="Fix"
          current={fix}
          options={[
            ["any", "Any"],
            ["yes", "Available"],
            ["no", "None yet"],
          ]}
          href={(v) => href({ fix: v })}
        />
        <FilterGroup
          label="Ignored"
          current={ignored}
          options={[
            ["hide", "Hide"],
            ["show", "Show"],
            ["only", "Only"],
          ]}
          href={(v) => href({ ignored: v })}
        />
      </div>

      {view === "advisory" ? (
        <ByAdvisory rows={filtered} canManage={canManage} canPatch={canPatch} />
      ) : (
        <ByDevice
          rows={filtered}
          devices={devices}
          scans={new Map(scans.map((s) => [s.deviceId, s]))}
          canPatch={canPatch}
        />
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Accepted risks</CardTitle>
        </CardHeader>
        <CardContent>
          {ignores.length === 0 ? (
            <p className="text-sm text-muted-foreground">No advisories are ignored.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Advisory</TableHead>
                  <TableHead>Scope</TableHead>
                  <TableHead>Reason</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead>By</TableHead>
                  <TableHead className="text-right">
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {ignores.map((i) => (
                  <TableRow key={i.id} className={i.active ? undefined : "opacity-60"}>
                    <TableCell className="font-mono text-xs">
                      <a href={osvUrl(i.advisoryId)} target="_blank" rel="noreferrer" className="hover:underline">
                        {i.advisoryId}
                      </a>
                    </TableCell>
                    <TableCell className="text-sm">{i.device ? i.device.name : "All devices"}</TableCell>
                    <TableCell className="max-w-96 truncate text-sm" title={i.reason}>
                      {i.reason}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {i.expiresAt ? `${utc(i.expiresAt.toISOString())}${i.active ? "" : " (expired)"}` : "never"}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{i.createdBy?.email ?? "—"}</TableCell>
                    <TableCell className="text-right">{canManage && <RemoveIgnoreButton ignoreId={i.id} />}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function FilterGroup({
  label,
  current,
  options,
  href,
}: {
  label: string;
  current: string;
  options: [string, string][];
  href: (value: string) => string;
}) {
  return (
    <div className="flex items-center gap-1">
      <span className="mr-1 text-xs text-muted-foreground">{label}</span>
      {options.map(([value, text]) => (
        <Link
          key={value}
          href={href(value)}
          aria-current={current === value ? "true" : undefined}
          className={`rounded-md px-2 py-0.5 text-xs ${current === value ? "bg-primary text-primary-foreground" : "border hover:bg-muted"}`}
        >
          {text}
        </Link>
      ))}
    </div>
  );
}

function ByAdvisory({ rows, canManage, canPatch }: { rows: FindingRow[]; canManage: boolean; canPatch: boolean }) {
  const groups = new Map<string, FindingRow[]>();
  for (const r of rows) groups.set(r.advisoryId, [...(groups.get(r.advisoryId) ?? []), r]);
  const list = [...groups.values()];
  if (list.length === 0) return <p className="text-sm text-muted-foreground">No findings match.</p>;
  return (
    <Card>
      <CardContent className="pt-6">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Severity</TableHead>
              <TableHead>Advisory</TableHead>
              <TableHead>Packages</TableHead>
              <TableHead>Devices</TableHead>
              <TableHead>Fix</TableHead>
              <TableHead className="text-right">
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {list.slice(0, MAX_ROWS).map((g) => {
              const a = g[0]!;
              const deviceNames = [...new Set(g.map((r) => r.deviceName))];
              const packages = [...new Set(g.map((r) => r.packageName))];
              const fixed = [...new Set(g.map((r) => r.fixedVersion).filter(Boolean))];
              const upgradable = [...new Set(g.filter((r) => r.fixedVersion && !r.ignored).map((r) => r.deviceId))];
              return (
                <TableRow key={a.advisoryId} className={g.every((r) => r.ignored) ? "opacity-60" : undefined}>
                  <TableCell>
                    <SeverityBadge severity={a.severity} score={a.score} />
                  </TableCell>
                  <TableCell className="max-w-96">
                    <a href={osvUrl(a.advisoryId)} target="_blank" rel="noreferrer" className="font-mono text-xs hover:underline">
                      {a.advisoryId}
                    </a>
                    {a.cves.length > 0 && <span className="ml-1 text-xs text-muted-foreground">{a.cves.slice(0, 3).join(", ")}</span>}
                    {a.summary && (
                      <p className="max-w-xs truncate text-xs text-muted-foreground" title={a.summary}>
                        {a.summary}
                      </p>
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{packages.join(", ")}</TableCell>
                  <TableCell className="text-sm">
                    <span title={deviceNames.join(", ")}>
                      {deviceNames.slice(0, 3).join(", ")}
                      {deviceNames.length > 3 ? ` +${deviceNames.length - 3}` : ""}
                    </span>
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {fixed.length ? fixed.slice(0, 2).join(", ") : <span className="font-sans text-muted-foreground">none yet</span>}
                  </TableCell>
                  <TableCell className="space-x-1 text-right whitespace-nowrap">
                    {canPatch && upgradable.length > 0 && (
                      <UpgradeButton
                        deviceIds={upgradable}
                        advisoryId={a.advisoryId}
                        targetLabel={upgradable.length === 1 ? (g.find((r) => r.deviceId === upgradable[0])?.deviceName ?? "1 device") : `${upgradable.length} devices`}
                      />
                    )}
                    {canManage && !g.some((r) => r.ignored?.teamWide) && <IgnoreButton advisoryId={a.advisoryId} />}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {list.length > MAX_ROWS && (
          <p className="mt-2 text-xs text-muted-foreground">Showing {MAX_ROWS} of {list.length} advisories; narrow the filters to see the rest.</p>
        )}
      </CardContent>
    </Card>
  );
}

function ByDevice({
  rows,
  devices,
  scans,
  canPatch,
}: {
  rows: FindingRow[];
  devices: { id: string; deviceId: string; name: string }[];
  scans: Map<string, Awaited<ReturnType<typeof listScanStates>>[number]>;
  canPatch: boolean;
}) {
  const byDevice = new Map<string, FindingRow[]>();
  for (const r of rows) byDevice.set(r.deviceRowId, [...(byDevice.get(r.deviceRowId) ?? []), r]);
  const list = [...devices].sort((a, b) => {
    const ra = byDevice.get(a.id) ?? [];
    const rb = byDevice.get(b.id) ?? [];
    const worst = (xs: FindingRow[]) => Math.max(0, ...xs.map((x) => SEVERITY_RANK[x.severity]));
    return worst(rb) - worst(ra) || rb.length - ra.length || a.name.localeCompare(b.name);
  });
  return (
    <Card>
      <CardContent className="pt-6">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Device</TableHead>
              <TableHead className="text-right">Critical</TableHead>
              <TableHead className="text-right">High</TableHead>
              <TableHead className="text-right">Medium</TableHead>
              <TableHead className="text-right">Low</TableHead>
              <TableHead className="text-right">Unrated</TableHead>
              <TableHead className="text-right">Fixable</TableHead>
              <TableHead>Scan</TableHead>
              <TableHead className="text-right">
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {list.slice(0, MAX_ROWS).map((d) => {
              const rs = byDevice.get(d.id) ?? [];
              const n = (s: VulnSeverity) => rs.filter((r) => r.severity === s).length;
              const fixable = rs.filter((r) => r.fixedVersion && !r.ignored).length;
              const scan = scans.get(d.id);
              return (
                <TableRow key={d.id}>
                  <TableCell>
                    <Link href={`/dashboard/devices/${d.deviceId}?tab=vulnerabilities`} className="text-sm hover:underline">
                      {d.name}
                    </Link>
                  </TableCell>
                  {(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const).map((s) => (
                    <TableCell key={s} className="text-right tabular-nums">
                      {n(s) || <span className="text-muted-foreground">0</span>}
                    </TableCell>
                  ))}
                  <TableCell className="text-right tabular-nums">{fixable}</TableCell>
                  <TableCell>
                    <ScanStatus
                      status={scan?.status ?? null}
                      detail={
                        scan
                          ? (scan.error ?? `${scan.packagesScanned}/${scan.packagesTotal} packages, ${utc(scan.scannedAt.toISOString())}`)
                          : null
                      }
                    />
                  </TableCell>
                  <TableCell className="text-right">
                    {canPatch && fixable > 0 && <UpgradeButton deviceIds={[d.deviceId]} targetLabel={d.name} />}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}
