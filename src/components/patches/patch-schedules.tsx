"use client";

import { useActionState, useEffect, useState, useTransition } from "react";
import Link from "next/link";
import {
  ApprovalHeldNotice,
  approvalHref,
  type HeldRequest,
} from "@/components/approvals/approval-held-notice";
import { useFormStatus } from "react-dom";
import { ClockIcon, PauseIcon, PlayIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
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
  createPatchScheduleAction,
  deletePatchScheduleAction,
  previewPatchCronAction,
  togglePatchScheduleAction,
  type PatchScheduleState,
} from "@/app/_actions/patches";
import type { PatchGroupOption } from "./patch-overview";

export interface PatchScheduleRow {
  id: string;
  name: string;
  scope: "security" | "all";
  cron: string;
  active: boolean;
  target: string;
  nextRunAt: string | null;
  lastRunAt: string | null;
  lastStatus: string | null;
  maintenanceOnly?: boolean;
  /** Why the server paused it, if it did. */
  pausedReason?: string | null;
  /** The approval request it is waiting on, if any. */
  waitingApprovalId?: string | null;
}

const NO_GROUP = "__none__";

const SCOPES = {
  security: "Security updates",
  all: "All updates",
} as const;

const PRESETS: [string, string][] = [
  ["0 3 * * *", "daily at 03:00"],
  ["0 4 * * 0", "weekly, Sunday 04:00"],
  ["0 4 * * 1-5", "weekdays at 04:00"],
  ["0 5 1 * *", "monthly, 1st at 05:00"],
];

function utc(iso: string) {
  return `${new Date(iso).toISOString().replace("T", " ").slice(0, 16)} UTC`;
}

function SaveButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : "Create patch schedule"}
    </Button>
  );
}

export function PatchSchedules({
  schedules,
  devices,
  groups,
}: {
  schedules: PatchScheduleRow[];
  devices: { deviceId: string; name: string }[];
  groups: PatchGroupOption[];
}) {
  const [state, formAction] = useActionState<PatchScheduleState, FormData>(
    createPatchScheduleAction,
    {},
  );
  const [cron, setCron] = useState("0 3 * * *");
  const [preview, setPreview] = useState<PatchScheduleState | null>(null);
  const [scope, setScope] = useState<keyof typeof SCOPES>("security");
  const [group, setGroup] = useState(NO_GROUP);
  const [selected, setSelected] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [held, setHeld] = useState<HeldRequest | null>(null);
  const [pending, startTransition] = useTransition();

  useEffect(() => {
    let cancelled = false;
    const timer = setTimeout(async () => {
      const result = await previewPatchCronAction(cron);
      if (!cancelled) setPreview(result);
    }, 400);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [cron]);

  const run = (fn: () => Promise<PatchScheduleState>) =>
    startTransition(async () => {
      const result = await fn();
      setError(result.error ?? null);
      setHeld(result.approval ?? null);
    });

  const groupLabels: Record<string, string> = {
    [NO_GROUP]: "Specific devices",
    ...Object.fromEntries(groups.map((g) => [g.id, g.name])),
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Patch schedules</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-xs text-muted-foreground">
          Each run builds the install command from the targets&apos; current
          package managers, evaluated in UTC like every schedule. Offline
          devices are skipped until the next run, and nothing is rebooted.
        </p>

        <form action={formAction} className="space-y-3 rounded-lg border p-3">
          <div className="flex flex-wrap gap-2">
            <Input name="name" placeholder="Name (e.g. nightly security)" required className="max-w-xs" />
            <Input
              name="cron"
              value={cron}
              onChange={(e) => setCron(e.target.value)}
              placeholder="0 3 * * *"
              required
              className="max-w-40 font-mono"
              aria-label="Cron expression (UTC)"
            />
            <Select name="scope" value={scope} items={SCOPES} onValueChange={(v) => v && setScope(v as keyof typeof SCOPES)}>
              <SelectTrigger className="w-44" aria-label="What to install">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="security">{SCOPES.security}</SelectItem>
                <SelectItem value="all">{SCOPES.all}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {PRESETS.map(([expr, label]) => (
              <Button
                key={expr}
                type="button"
                size="sm"
                variant={cron === expr ? "default" : "outline"}
                onClick={() => setCron(expr)}
              >
                {label}
              </Button>
            ))}
          </div>

          {preview && (
            <p className={`text-xs ${preview.error ? "text-destructive" : "text-muted-foreground"}`}>
              {preview.error ?? `Next runs (UTC): ${preview.preview}`}
            </p>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Select name="groupId" value={group} items={groupLabels} onValueChange={(v) => v && setGroup(v)}>
              <SelectTrigger className="w-52" size="sm" aria-label="Targets">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={NO_GROUP}>Specific devices</SelectItem>
                {groups.map((g) => (
                  <SelectItem key={g.id} value={g.id}>
                    {g.name} ({g.deviceCount})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <span className="text-xs text-muted-foreground">
              {group === NO_GROUP
                ? "Targets are fixed to the devices you tick."
                : "Targets resolve at run time, so devices added to the group are patched too."}
            </span>
          </div>

          {group === NO_GROUP && (
            <div className="grid gap-2 rounded-lg border p-3 sm:grid-cols-2 lg:grid-cols-3">
              {devices.length === 0 && (
                <p className="text-sm text-muted-foreground">No devices yet.</p>
              )}
              {devices.map((d) => (
                <label
                  key={d.deviceId}
                  className="flex cursor-pointer items-center gap-2 rounded-md p-1.5 text-sm hover:bg-accent/50"
                >
                  <Checkbox
                    name="deviceIds"
                    value={d.deviceId}
                    checked={selected.includes(d.deviceId)}
                    onCheckedChange={() =>
                      setSelected((prev) =>
                        prev.includes(d.deviceId)
                          ? prev.filter((x) => x !== d.deviceId)
                          : [...prev, d.deviceId],
                      )
                    }
                  />
                  <span className="truncate">{d.name}</span>
                </label>
              ))}
            </div>
          )}

          <label className="flex items-start gap-2 text-sm">
            <Checkbox name="maintenanceOnly" value="on" className="mt-0.5" />
            <span>
              Only run inside a maintenance window
              <span className="block text-xs text-muted-foreground">
                Each run goes only to targets in a window at that moment; with none, the run is skipped and recorded, not replayed later.
              </span>
            </span>
          </label>

          {state.error && <p className="text-sm text-destructive">{state.error}</p>}
          {state.approval && (
            <ApprovalHeldNotice
              key={state.approval.requestId}
              held={state.approval}
              what="Starting this patch schedule"
              approved={<p className="text-emerald-600">Approved. The schedule is active.</p>}
            />
          )}
          <SaveButton />
        </form>

        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        {held && (
          <ApprovalHeldNotice
            held={held}
            what="Resuming this patch schedule"
            approved={<p className="text-emerald-600">Approved. The schedule is active again.</p>}
          />
        )}

        {schedules.length === 0 ? (
          <p className="text-sm text-muted-foreground">No patch schedules yet.</p>
        ) : (
          <div className="space-y-2">
            {schedules.map((s) => (
              <div key={s.id} className="rounded-lg border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <ClockIcon className="size-4 shrink-0 text-muted-foreground" />
                  <span className="font-medium">{s.name}</span>
                  <Badge variant={s.active ? "default" : s.waitingApprovalId ? "outline" : "secondary"}>
                    {s.active ? "active" : s.waitingApprovalId ? "waiting for approval" : "paused"}
                  </Badge>
                  <Badge variant="outline">{SCOPES[s.scope]}</Badge>
                  <code className="text-xs text-muted-foreground">{s.cron}</code>
                  {s.maintenanceOnly && <Badge variant="outline">maintenance windows only</Badge>}
                  <span className="truncate text-xs text-muted-foreground">{s.target}</span>
                  <div className="ml-auto flex gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={pending}
                      onClick={() => run(() => togglePatchScheduleAction(s.id, !s.active && !s.waitingApprovalId))}
                    >
                      {s.active || s.waitingApprovalId ? <PauseIcon /> : <PlayIcon />}
                      {s.active ? "Pause" : s.waitingApprovalId ? "Withdraw" : "Resume"}
                    </Button>
                    <AlertDialog>
                      <AlertDialogTrigger
                        render={
                          <Button size="sm" variant="destructive" disabled={pending}>
                            Delete
                          </Button>
                        }
                      />
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>Delete {s.name}?</AlertDialogTitle>
                          <AlertDialogDescription>
                            The schedule stops running. Patch runs it already
                            dispatched stay in the history and audit log.
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel>Cancel</AlertDialogCancel>
                          <AlertDialogAction
                            variant="destructive"
                            onClick={() => run(() => deletePatchScheduleAction(s.id))}
                          >
                            Delete schedule
                          </AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  </div>
                </div>
                <p className="mt-2 text-xs text-muted-foreground">
                  {s.active && s.nextRunAt ? `next ${utc(s.nextRunAt)}` : "paused"}
                  {s.lastRunAt ? ` · last ${utc(s.lastRunAt)}` : ""}
                  {s.lastStatus ? ` · ${s.lastStatus}` : ""}
                </p>
                {!s.active && s.pausedReason && (
                  <p className="mt-1 text-xs text-amber-600 dark:text-amber-400">
                    {s.pausedReason}
                    {s.waitingApprovalId && (
                      <>
                        {" "}
                        <Link href={approvalHref(s.waitingApprovalId)} className="underline underline-offset-2">
                          View the request
                        </Link>
                      </>
                    )}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
