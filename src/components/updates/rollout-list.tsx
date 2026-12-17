"use client";

import Link from "next/link";
import { useEffect, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { PauseIcon, PlayIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { setRolloutStateAction } from "@/app/_actions/rollouts";

export interface RolloutDeviceView {
  name: string;
  deviceId: string;
  state: string;
  from: string | null;
  to: string | null;
  /** What the device reports now. */
  current: string | null;
  online: boolean;
  error: string | null;
  sentAt: string | null;
  /** Set while SENT and back on target: the soak is running. */
  soakingSince: string | null;
  finishedAt: string | null;
}

export interface RolloutView {
  id: string;
  status: string;
  scope: string;
  createdBy: string;
  createdAt: string;
  finishedAt: string | null;
  haltReason: string | null;
  targets: { arch: string; version: string }[];
  strategy: {
    canary: string;
    waveSize: number;
    waveIntervalMinutes: number;
    failureThresholdPercent: number;
    updateTimeoutMinutes: number;
    soakMinutes: number;
  };
  counts: {
    total: number;
    pending: number;
    sent: number;
    succeeded: number;
    failed: number;
    skipped: number;
  };
  next: string | null;
  groups: { label: string; devices: RolloutDeviceView[] }[];
  /** Only sends to devices inside a maintenance window. */
  maintenanceOnly?: boolean;
  /** Pending devices outside their window right now. */
  heldOutsideWindow?: number;
}

const POLL_MS = 10_000;

const STATUS_BADGE: Record<string, { label: string; variant: "default" | "secondary" | "outline" | "destructive" }> = {
  RUNNING: { label: "running", variant: "default" },
  PAUSED: { label: "paused", variant: "secondary" },
  COMPLETED: { label: "completed", variant: "outline" },
  FAILED: { label: "halted", variant: "destructive" },
  CANCELLED: { label: "cancelled", variant: "outline" },
};

const DEVICE_STATE: Record<string, { label: string; variant: "default" | "secondary" | "outline" | "destructive" }> = {
  PENDING: { label: "pending", variant: "outline" },
  SENT: { label: "updating", variant: "secondary" },
  SUCCEEDED: { label: "updated", variant: "default" },
  FAILED: { label: "failed", variant: "destructive" },
  SKIPPED: { label: "skipped", variant: "outline" },
};

function when(iso: string) {
  return (
    <time dateTime={iso} suppressHydrationWarning>
      {new Date(iso).toLocaleString()}
    </time>
  );
}

function deviceNote(d: RolloutDeviceView): string {
  if (d.error) return d.error;
  if (d.state === "SENT") {
    return d.soakingSince
      ? `On ${d.current ?? "?"}, soaking since ${new Date(d.soakingSince).toLocaleTimeString()}`
      : d.online
        ? `Installing (reports ${d.current ?? "?"})`
        : "Restarting";
  }
  if (d.state === "PENDING" && !d.online) return "Offline; waits for a later wave";
  return "";
}

function ProgressBar({ counts }: { counts: RolloutView["counts"] }) {
  const total = Math.max(1, counts.total);
  const pct = (n: number) => `${(n / total) * 100}%`;
  return (
    <div
      className="flex h-2 w-full overflow-hidden rounded-full bg-muted"
      role="img"
      aria-label={`${counts.succeeded} updated, ${counts.failed} failed, ${counts.sent} in progress, ${counts.pending} pending, ${counts.skipped} skipped`}
    >
      <div className="bg-emerald-500" style={{ width: pct(counts.succeeded) }} />
      <div className="bg-destructive" style={{ width: pct(counts.failed) }} />
      <div className="bg-sky-500" style={{ width: pct(counts.sent) }} />
    </div>
  );
}

function RolloutCard({ r, canManage }: { r: RolloutView; canManage: boolean }) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState(r.status === "RUNNING" || r.status === "PAUSED");
  const badge = STATUS_BADGE[r.status] ?? { label: r.status.toLowerCase(), variant: "outline" as const };
  const active = r.status === "RUNNING" || r.status === "PAUSED";

  const act = (to: "pause" | "resume" | "cancel") =>
    start(async () => {
      const res = await setRolloutStateAction(r.id, to);
      setError(res.error ?? null);
      if (res.ok) router.refresh();
    });

  return (
    <div className="space-y-3 rounded-lg border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">
          {r.targets.map((t) => `${t.version} (${t.arch})`).join(", ") || "No target"}
        </span>
        <Badge variant={badge.variant}>{badge.label}</Badge>
        {r.maintenanceOnly && (
          <Badge variant="outline">
            maintenance windows only
            {r.heldOutsideWindow ? ` · ${r.heldOutsideWindow} waiting` : ""}
          </Badge>
        )}
        <span className="text-xs text-muted-foreground">
          {r.scope} · by {r.createdBy} · {when(r.createdAt)}
          {r.finishedAt && <> · ended {when(r.finishedAt)}</>}
        </span>
        {canManage && active && (
          <div className="ml-auto flex gap-2">
            {r.status === "RUNNING" ? (
              <Button size="sm" variant="outline" disabled={pending} onClick={() => act("pause")}>
                <PauseIcon />
                Pause
              </Button>
            ) : (
              <Button size="sm" variant="outline" disabled={pending} onClick={() => act("resume")}>
                <PlayIcon />
                Resume
              </Button>
            )}
            <AlertDialog>
              <AlertDialogTrigger
                render={
                  <Button size="sm" variant="destructive" disabled={pending}>
                    Cancel rollout
                  </Button>
                }
              />
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>Cancel this rollout?</AlertDialogTitle>
                  <AlertDialogDescription>
                    Devices not yet sent the update are skipped. Updates already
                    sent cannot be recalled; their outcome is still recorded.
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>Keep it</AlertDialogCancel>
                  <AlertDialogAction variant="destructive" onClick={() => act("cancel")}>
                    Cancel rollout
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          </div>
        )}
      </div>

      <ProgressBar counts={r.counts} />
      <p className="text-xs text-muted-foreground">
        {r.counts.succeeded} updated · {r.counts.failed} failed · {r.counts.sent} in progress ·{" "}
        {r.counts.pending} pending · {r.counts.skipped} skipped · canary {r.strategy.canary}, waves
        of {r.strategy.waveSize} every {r.strategy.waveIntervalMinutes} min, halt above{" "}
        {r.strategy.failureThresholdPercent}% · back within {r.strategy.updateTimeoutMinutes} min,
        soak {r.strategy.soakMinutes} min
      </p>
      {r.haltReason && (
        <p className="text-sm text-destructive">Stopped: {r.haltReason}</p>
      )}
      {r.next && <p className="text-sm">{r.next}</p>}
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}

      <Button size="sm" variant="ghost" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        {open ? "Hide devices" : "Show devices"}
      </Button>

      {open &&
        r.groups.map((g) => {
          const done = g.devices.filter((d) => d.state === "SUCCEEDED").length;
          const failed = g.devices.filter((d) => d.state === "FAILED").length;
          return (
            <div key={g.label} className="space-y-1">
              <p className="text-sm font-medium">
                {g.label}{" "}
                <span className="font-normal text-muted-foreground">
                  · {g.devices.length} device{g.devices.length === 1 ? "" : "s"}
                  {done || failed ? ` · ${done} updated, ${failed} failed` : ""}
                </span>
              </p>
              <div className="overflow-x-auto rounded-lg border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Device</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead>Version</TableHead>
                      <TableHead>Details</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {g.devices.map((d) => {
                      const s = DEVICE_STATE[d.state] ?? { label: d.state, variant: "outline" as const };
                      return (
                        <TableRow key={d.deviceId}>
                          <TableCell>
                            <Link href={`/dashboard/devices/${d.deviceId}`} className="hover:underline">
                              {d.name}
                            </Link>
                            {!d.online && (
                              <span className="ml-2 text-xs text-muted-foreground">offline</span>
                            )}
                          </TableCell>
                          <TableCell>
                            <Badge variant={s.variant}>{s.label}</Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {d.from ?? "?"}
                            {d.to ? ` → ${d.to}` : ""}
                          </TableCell>
                          <TableCell className="max-w-md truncate text-xs text-muted-foreground" title={deviceNote(d)}>
                            {deviceNote(d)}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            </div>
          );
        })}
    </div>
  );
}

export function RolloutList({
  rollouts,
  canManage,
}: {
  rollouts: RolloutView[];
  canManage: boolean;
}) {
  const router = useRouter();
  // Halted and cancelled rollouts can still have updates in flight.
  const live = rollouts.some(
    (r) => r.status === "RUNNING" || r.status === "PAUSED" || r.counts.sent > 0,
  );

  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") router.refresh();
    }, POLL_MS);
    return () => window.clearInterval(timer);
  }, [live, router]);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Rollouts</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {rollouts.length === 0 ? (
          <p className="text-sm text-muted-foreground">No rollouts yet.</p>
        ) : (
          rollouts.map((r) => <RolloutCard key={r.id} r={r} canManage={canManage} />)
        )}
        {live && (
          <p className="text-xs text-muted-foreground">Refreshes every {POLL_MS / 1000} seconds.</p>
        )}
      </CardContent>
    </Card>
  );
}
