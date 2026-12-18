"use client";

import { useEffect, useRef, useState, useTransition } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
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
import { useEventStream, type CommandRun } from "@/components/realtime/event-stream";
import { ApprovalHeldNotice } from "@/components/approvals/approval-held-notice";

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
  const [progressOpen, setProgressOpen] = useState(false);
  const tracked = !!result && !result.error && ((result.runs?.length ?? 0) > 0 || (result.heldRequests?.length ?? 0) > 0);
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
                start(async () => {
                  const r = await upgradeVulnerablePackagesAction({ deviceIds, advisoryId });
                  setResult(r);
                  if (!r.error && ((r.runs?.length ?? 0) > 0 || (r.heldRequests?.length ?? 0) > 0)) setProgressOpen(true);
                })
              }
            >
              Upgrade
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      {result?.error && (
        <span role="alert" className="text-xs text-destructive">
          {result.error}
        </span>
      )}
      {tracked && (
        <>
          <UpgradeStatusLine result={result} onOpen={() => setProgressOpen(true)} />
          <Dialog open={progressOpen} onOpenChange={setProgressOpen}>
            <DialogContent className="sm:max-w-2xl">
              <DialogHeader>
                <DialogTitle>Upgrading packages on {targetLabel}</DialogTitle>
                <DialogDescription>
                  Follows each device live. You can close this window: the
                  runs keep going and stay listed under{" "}
                  <Link href="/dashboard/patches" className="underline underline-offset-2">
                    Patches → Recent patch runs
                  </Link>
                  .
                </DialogDescription>
              </DialogHeader>
              <UpgradeProgress result={result} />
            </DialogContent>
          </Dialog>
        </>
      )}
    </span>
  );
}

type RunState = "queued" | "running" | "succeeded" | "failed";

function runState(run: CommandRun | undefined): RunState {
  if (!run) return "queued";
  if (!run.finished) return run.status.toLowerCase() === "accepted" ? "queued" : "running";
  return run.status.toUpperCase() === "SUCCEEDED" && (run.exitCode ?? 0) === 0 ? "succeeded" : "failed";
}

/** Every command this upgrade sent, including those released by approvals since. */
function useUpgradeRuns(result: UpgradeResult) {
  const { runs, approvals } = useEventStream();
  const all = [
    ...(result.runs ?? []),
    ...(result.heldRequests ?? []).flatMap((h) => (approvals[h.requestId]?.status === "APPROVED" ? approvals[h.requestId]!.dispatched : [])),
  ];
  const waiting = (result.heldRequests ?? []).filter((h) => (approvals[h.requestId]?.status ?? "PENDING") === "PENDING");
  const states = all.map((r) => ({ ...r, run: runs[r.commandId], state: runState(runs[r.commandId]) }));
  return { states, waiting };
}

/** One line under the button: where the upgrade stands, and a way back to the details. */
function UpgradeStatusLine({ result, onOpen }: { result: UpgradeResult; onOpen: () => void }) {
  const { states, waiting } = useUpgradeRuns(result);
  const count = (s: RunState) => states.filter((r) => r.state === s).length;
  const active = count("queued") + count("running");
  const parts = [
    active ? `${active} running` : null,
    count("succeeded") ? `${count("succeeded")} done` : null,
    count("failed") ? `${count("failed")} failed` : null,
    waiting.length ? `${waiting.reduce((n, h) => n + h.deviceIds.length, 0)} awaiting approval` : null,
    result.skipped?.length ? `${result.skipped.length} skipped` : null,
  ].filter(Boolean);
  return (
    <button
      type="button"
      onClick={onOpen}
      className={`text-xs underline-offset-2 hover:underline ${count("failed") ? "text-destructive" : "text-muted-foreground"}`}
    >
      {parts.join(" · ") || "Sent"} · details
    </button>
  );
}

const STATE_BADGE: Record<RunState, { label: string; variant: "outline" | "secondary" | "default" | "destructive" }> = {
  queued: { label: "queued", variant: "outline" },
  running: { label: "running", variant: "secondary" },
  succeeded: { label: "done", variant: "default" },
  failed: { label: "failed", variant: "destructive" },
};

const OUTPUT_TAIL = 6000;

/** Live command output that stays pinned to the newest line unless the reader scrolls up. */
function LogPane({ text, live }: { text: string; live: boolean }) {
  const ref = useRef<HTMLPreElement>(null);
  const pinned = useRef(true);
  useEffect(() => {
    const el = ref.current;
    if (el && pinned.current) el.scrollTop = el.scrollHeight;
  }, [text]);
  return (
    <pre
      ref={ref}
      onScroll={(e) => {
        const el = e.currentTarget;
        pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
      }}
      aria-live={live ? "polite" : undefined}
      className="mt-2 h-48 overflow-auto rounded bg-zinc-950 p-2 font-mono text-xs whitespace-pre-wrap text-zinc-100"
    >
      {text}
    </pre>
  );
}

function UpgradeProgress({ result }: { result: UpgradeResult }) {
  const router = useRouter();
  const { states, waiting } = useUpgradeRuns(result);
  const names = result.names ?? {};
  const allDone = states.length > 0 && waiting.length === 0 && states.every((r) => r.state === "succeeded" || r.state === "failed");
  const refreshed = useRef(false);
  useEffect(() => {
    // The worker re-collects the inventory after each run and the next scan
    // resolves the findings; refresh once so the counts start to follow.
    if (allDone && !refreshed.current) {
      refreshed.current = true;
      router.refresh();
    }
  }, [allDone, router]);

  const finished = states.filter((r) => r.state === "succeeded" || r.state === "failed").length;
  const total = states.length + waiting.reduce((n, h) => n + h.deviceIds.length, 0);
  const pct = total ? Math.round((finished / total) * 100) : 0;

  return (
    <div className="max-h-[70vh] space-y-3 overflow-y-auto">
      {total > 0 && (
        <div className="space-y-1">
          <div className="flex justify-between text-xs text-muted-foreground">
            <span>
              {finished} of {total} device{total === 1 ? "" : "s"} finished
            </span>
            <span>{pct}%</span>
          </div>
          <div
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={total}
            aria-valuenow={finished}
            aria-label="Upgrade progress"
            className="h-1.5 overflow-hidden rounded-full bg-muted"
          >
            <div
              className={`h-full rounded-full transition-[width] duration-500 ${states.some((r) => r.state === "failed") ? "bg-destructive" : "bg-primary"}`}
              style={{ width: `${pct}%` }}
            />
          </div>
        </div>
      )}
      {states.map(({ deviceId, commandId, run, state }) => {
        const output = run?.lines.map((l) => l.data).join("") ?? "";
        const tail = output.length > OUTPUT_TAIL ? `…${output.slice(-OUTPUT_TAIL)}` : output;
        const badge = STATE_BADGE[state];
        return (
          <div key={commandId} className="rounded-lg border p-3">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="font-medium">{names[deviceId] ?? deviceId}</span>
              <Badge variant={badge.variant}>
                {state === "running" && <span className="mr-1 inline-block size-1.5 animate-pulse rounded-full bg-current" />}
                {badge.label}
              </Badge>
              {run?.finished && run.exitCode !== null && <span className="text-xs text-muted-foreground">exit {run.exitCode}</span>}
              {run?.finished && run.durationMs !== null && (
                <span className="text-xs text-muted-foreground">{Math.round(run.durationMs / 1000)}s</span>
              )}
              {state === "queued" && <span className="ml-auto text-xs text-muted-foreground">waiting for the agent</span>}
            </div>
            {run?.error && <p className="mt-2 text-xs text-destructive">{run.error}</p>}
            <LogPane text={tail || (state === "queued" ? "Not started yet." : "No output yet.")} live={state === "running"} />
          </div>
        );
      })}
      {(result.heldRequests ?? []).map((h) => (
        <div key={h.requestId} className="rounded-lg border p-3">
          <p className="mb-1 text-sm font-medium">{h.deviceIds.map((d) => names[d] ?? d).join(", ")}</p>
          <ApprovalHeldNotice
            held={h}
            what="This upgrade"
            approved={<p className="text-emerald-600">Approved: the runs are listed above.</p>}
          />
        </div>
      ))}
      {(result.skipped?.length ?? 0) > 0 && (
        <div className="rounded-lg border border-dashed p-3 text-xs text-muted-foreground">
          <p className="mb-1 font-medium">Skipped</p>
          <ul className="list-inside list-disc">
            {result.skipped!.map((s) => (
              <li key={s.deviceId}>
                {names[s.deviceId] ?? s.deviceId}: {s.reason}
              </li>
            ))}
          </ul>
        </div>
      )}
      {allDone && (
        <p role="status" className="text-xs text-muted-foreground">
          Finished. The inventory is refreshed after each run; findings close on the next scan, usually within a few minutes.
        </p>
      )}
    </div>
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
