"use client";

import { utc } from "@/lib/vuln/format";
import { FindingsTable, RescanButton, ScanStatus, UpgradeButton, type FindingView } from "./vuln-ui";

export interface DeviceScanView {
  status: string;
  ecosystem: string | null;
  error: string | null;
  scannedAt: string;
  packagesScanned: number;
  packagesTotal: number;
  requested: boolean;
}

/** The Vulnerabilities tab on a device page. */
export function DeviceVulnerabilities({
  deviceId,
  deviceName,
  rows,
  scan,
  canManage,
  canPatch,
}: {
  deviceId: string;
  deviceName: string;
  rows: FindingView[];
  scan: DeviceScanView | null;
  canManage: boolean;
  canPatch: boolean;
}) {
  const fixable = rows.filter((r) => r.fixedVersion && !r.ignored).length;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-0.5 text-sm">
          {scan ? (
            <>
              <p>
                <ScanStatus status={scan.status} />{" "}
                <span className="text-xs text-muted-foreground">
                  {scan.ecosystem ? `${scan.ecosystem} · ` : ""}
                  {utc(scan.scannedAt)}
                  {scan.status === "OK" || scan.status === "PARTIAL"
                    ? ` · ${scan.packagesScanned} of ${scan.packagesTotal} packages`
                    : ""}
                  {scan.requested ? " · rescan requested" : ""}
                </span>
              </p>
              {scan.status === "PARTIAL" && (
                <p className="text-xs text-amber-700 dark:text-amber-400">
                  The agent cut its package list to fit the broker&apos;s message
                  limit, so only part of this host was checked.
                </p>
              )}
              {scan.error && scan.status !== "OK" && <p className="text-xs text-muted-foreground">{scan.error}</p>}
            </>
          ) : (
            <p className="text-xs text-muted-foreground">
              Not scanned yet. The first scan runs a few minutes after the device reports its inventory.
            </p>
          )}
        </div>
        <div className="flex items-center gap-2">
          {canManage && <RescanButton deviceId={deviceId} />}
          {canPatch && fixable > 0 && <UpgradeButton deviceIds={[deviceId]} targetLabel={deviceName} />}
        </div>
      </div>
      <FindingsTable rows={rows} showDevice={false} canManage={canManage} />
    </div>
  );
}
