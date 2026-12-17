"use client";

import { useState, useTransition } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  ignoreAdvisoryAction,
  removeIgnoreAction,
  rescanDeviceAction,
  upgradeVulnerablePackagesAction,
  type UpgradeResult,
} from "@/app/_actions/vulnerabilities";
import { osvUrl, utc } from "@/lib/vuln/format";

export type VulnSeverityName = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

/** One open finding, serialised for the browser. */
export interface FindingView {
  id: string;
  deviceId: string;
  deviceName: string;
  advisoryId: string;
  severity: VulnSeverityName;
  score: number | null;
  summary: string;
  cves: string[];
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  firstSeenAt: string;
  ignored: { id: string; teamWide: boolean; reason: string; expiresAt: string | null } | null;
}

export function SeverityBadge({ severity, score }: { severity: VulnSeverityName; score?: number | null }) {
  const label = `${severity.charAt(0)}${severity.slice(1).toLowerCase()}${score != null ? ` ${score.toFixed(1)}` : ""}`;
  switch (severity) {
    case "CRITICAL":
      return <Badge variant="destructive">{label}</Badge>;
    case "HIGH":
      return (
        <Badge variant="outline" className="border-orange-500/60 text-orange-700 dark:text-orange-400">
          {label}
        </Badge>
      );
    case "MEDIUM":
      return (
        <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-400">
          {label}
        </Badge>
      );
    case "LOW":
      return <Badge variant="secondary">{label}</Badge>;
    default:
      return <Badge variant="outline">{label}</Badge>;
  }
}

const SCAN_LABELS: Record<string, string> = {
  OK: "scanned",
  PARTIAL: "partial scan",
  UNSUPPORTED: "OS not supported",
  FAILED: "scan failed",
};

export function ScanStatus({
  status,
  detail,
}: {
  status: string | null;
  /** Shown as a tooltip: the error, or packages scanned of total. */
  detail?: string | null;
}) {
  if (!status) return <span className="text-xs text-muted-foreground">not scanned yet</span>;
  const tone =
    status === "OK"
      ? "text-muted-foreground"
      : status === "FAILED"
        ? "text-destructive"
        : "text-amber-700 dark:text-amber-400";
  return (
    <span className={`text-xs ${tone}`} title={detail ?? undefined}>
      {SCAN_LABELS[status] ?? status.toLowerCase()}
    </span>
  );
}

function ErrorText({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <p role="alert" className="text-xs text-destructive">
      {error}
    </p>
  );
}

/**
 * Accept the risk of an advisory: on one device, or team-wide. A reason is
 * required; the expiry is optional and the ignore lapses after that day.
 */
export function IgnoreButton({
  advisoryId,
  deviceId,
  deviceName,
  size = "sm",
}: {
  advisoryId: string;
  /** Offer "this device only" when set. */
  deviceId?: string;
  deviceName?: string;
  size?: "sm" | "xs";
}) {
  const [open, setOpen] = useState(false);
  const [scope, setScope] = useState<"device" | "team">(deviceId ? "device" : "team");
  const [reason, setReason] = useState("");
  const [expiresOn, setExpiresOn] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    start(async () => {
      const r = await ignoreAdvisoryAction({
        advisoryId,
        deviceId: scope === "device" ? deviceId : null,
        reason,
        expiresOn,
      });
      if (r.error) setError(r.error);
      else {
        setOpen(false);
        setReason("");
        setExpiresOn("");
        setError(null);
      }
    });
  };

  return (
    <>
      <Button size={size} variant="ghost" onClick={() => setOpen(true)}>
        Ignore
      </Button>
      {open && (
        <Dialog open onOpenChange={(o) => !o && setOpen(false)}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>Ignore {advisoryId}</DialogTitle>
              <DialogDescription>
                Accepting the risk hides the advisory from the open counts and
                stops it alerting. It is recorded in the audit log.
              </DialogDescription>
            </DialogHeader>
            <form onSubmit={submit} className="space-y-4">
              {deviceId && (
                <fieldset className="space-y-1.5 text-sm">
                  <legend className="font-medium">Where</legend>
                  <label className="flex items-center gap-2">
                    <input type="radio" name="scope" checked={scope === "device"} onChange={() => setScope("device")} />
                    Only on {deviceName ?? "this device"}
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="radio" name="scope" checked={scope === "team"} onChange={() => setScope("team")} />
                    On every device in the team
                  </label>
                </fieldset>
              )}
              <div className="space-y-1.5">
                <label htmlFor={`ignore-reason-${advisoryId}`} className="block text-sm font-medium">
                  Reason
                </label>
                <textarea
                  id={`ignore-reason-${advisoryId}`}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  rows={3}
                  maxLength={500}
                  required
                  placeholder="e.g. the vulnerable feature is not enabled on these hosts"
                  className="w-full rounded-lg border border-input bg-transparent px-2.5 py-1.5 text-sm outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor={`ignore-expiry-${advisoryId}`} className="block text-sm font-medium">
                  Expires (optional, end of day UTC)
                </label>
                <Input
                  id={`ignore-expiry-${advisoryId}`}
                  type="date"
                  value={expiresOn}
                  onChange={(e) => setExpiresOn(e.target.value)}
                  className="w-44"
                />
              </div>
              <ErrorText error={error} />
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={pending || reason.trim().length < 3}>
                  {pending ? "Saving…" : "Ignore advisory"}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      )}
    </>
  );
}

export function RemoveIgnoreButton({ ignoreId }: { ignoreId: string }) {
  const [pending, start] = useTransition();
  const [error, setError] = useState<string | null>(null);
  return (
    <span className="inline-flex flex-col items-end gap-1">
      <Button
        size="xs"
        variant="ghost"
        disabled={pending}
        onClick={() =>
          start(async () => {
            const r = await removeIgnoreAction(ignoreId);
            setError(r.error ?? null);
          })
        }
      >
        {pending ? "Removing…" : "Stop ignoring"}
      </Button>
      <ErrorText error={error} />
    </span>
  );
}

export function RescanButton({ deviceId }: { deviceId: string }) {
  const [pending, start] = useTransition();
  const [note, setNote] = useState<string | null>(null);
  return (
    <span className="inline-flex items-center gap-2">
      <Button
        size="sm"
        variant="outline"
        disabled={pending}
        onClick={() =>
          start(async () => {
            const r = await rescanDeviceAction(deviceId);
            setNote(r.error ?? "Rescan requested; results appear within a few minutes.");
          })
        }
      >
        {pending ? "Requesting…" : "Rescan"}
      </Button>
      {note && <span className="text-xs text-muted-foreground">{note}</span>}
    </span>
  );
}

/**
 * Upgrades the installed packages behind open, unignored findings that have
 * a released fix. The server builds the command; this only names targets.
 */
export function UpgradeButton({
  deviceIds,
  advisoryId,
  targetLabel,
  disabled = false,
}: {
  deviceIds?: string[];
  advisoryId?: string;
  /** "web-01", "3 devices" or "every affected device". */
  targetLabel: string;
  disabled?: boolean;
}) {
  const [pending, start] = useTransition();
  const [result, setResult] = useState<UpgradeResult | null>(null);
  return (
    <span className="inline-flex flex-col items-end gap-1">
      <AlertDialog>
        <AlertDialogTrigger
          disabled={disabled || pending}
          render={
            <Button size="sm" variant="outline" disabled={disabled || pending}>
              {pending ? "Sending…" : "Upgrade affected packages"}
            </Button>
          }
        />
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Upgrade affected packages on {targetLabel}?</AlertDialogTitle>
            <AlertDialogDescription>
              Refreshes the package lists and upgrades the installed packages
              that have a released fix{advisoryId ? ` for ${advisoryId}` : ""}.
              It runs as root through the normal command path, so your role&apos;s
              command restrictions and the team&apos;s approval policy apply.
              Services may restart; nothing is rebooted.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                start(async () => setResult(await upgradeVulnerablePackagesAction({ deviceIds, advisoryId })))
              }
            >
              Upgrade
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      {result && (
        <span role="status" className={`text-xs ${result.error ? "text-destructive" : "text-muted-foreground"}`}>
          {result.error ??
            [
              result.dispatched ? `Sent to ${result.dispatched} device(s)` : null,
              result.held ? `${result.held} device(s) waiting for approval` : null,
              result.skipped?.length
                ? `skipped ${result.skipped.length}: ${[...new Set(result.skipped.map((s) => s.reason))].join("; ")}`
                : null,
            ]
              .filter(Boolean)
              .join(" · ")}
        </span>
      )}
    </span>
  );
}

/** Findings as a table, with per-row ignore controls. */
export function FindingsTable({
  rows,
  showDevice,
  canManage,
  emptyText = "No open findings.",
}: {
  rows: FindingView[];
  showDevice: boolean;
  canManage: boolean;
  emptyText?: string;
}) {
  if (rows.length === 0) return <p className="text-sm text-muted-foreground">{emptyText}</p>;
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Severity</TableHead>
          <TableHead>Advisory</TableHead>
          <TableHead>Package</TableHead>
          <TableHead>Installed</TableHead>
          <TableHead>Fixed in</TableHead>
          {showDevice && <TableHead>Device</TableHead>}
          <TableHead>First seen</TableHead>
          <TableHead className="text-right">
            <span className="sr-only">Actions</span>
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((r) => (
          <TableRow key={r.id} className={r.ignored ? "opacity-60" : undefined}>
            <TableCell>
              <SeverityBadge severity={r.severity} score={r.score} />
            </TableCell>
            <TableCell className="max-w-80">
              <a href={osvUrl(r.advisoryId)} target="_blank" rel="noreferrer" className="font-mono text-xs underline-offset-4 hover:underline">
                {r.advisoryId}
              </a>
              {r.cves.length > 0 && (
                <span className="ml-1 text-xs text-muted-foreground">{r.cves.slice(0, 2).join(", ")}{r.cves.length > 2 ? ` +${r.cves.length - 2}` : ""}</span>
              )}
              {r.summary && <p className="max-w-xs truncate text-xs text-muted-foreground" title={r.summary}>{r.summary}</p>}
              {r.ignored && (
                <p className="text-xs text-muted-foreground">
                  Ignored{r.ignored.teamWide ? " team-wide" : ""}: {r.ignored.reason}
                  {r.ignored.expiresAt ? ` (until ${r.ignored.expiresAt.slice(0, 10)})` : ""}
                </p>
              )}
            </TableCell>
            <TableCell className="font-mono text-xs">{r.packageName}</TableCell>
            <TableCell className="font-mono text-xs">{r.installedVersion}</TableCell>
            <TableCell className="font-mono text-xs">
              {r.fixedVersion ?? <span className="font-sans text-muted-foreground">no fix yet</span>}
            </TableCell>
            {showDevice && <TableCell className="text-sm">{r.deviceName}</TableCell>}
            <TableCell className="text-xs text-muted-foreground">{utc(r.firstSeenAt)}</TableCell>
            <TableCell className="text-right">
              {canManage &&
                (r.ignored ? (
                  <RemoveIgnoreButton ignoreId={r.ignored.id} />
                ) : (
                  <IgnoreButton advisoryId={r.advisoryId} deviceId={r.deviceId} deviceName={r.deviceName} size="xs" />
                ))}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
