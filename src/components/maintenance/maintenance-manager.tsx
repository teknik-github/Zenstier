"use client";

import * as React from "react";
import { useFormStatus } from "react-dom";
import { WrenchIcon } from "lucide-react";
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
  previewRecurringAction,
  saveWindowAction,
  setWindowStateAction,
  type MaintenanceActionState,
} from "@/app/_actions/maintenance";
import { MAINTENANCE_LIMITS, formatUtc } from "@/lib/maintenance";

export interface WindowRow {
  id: string;
  name: string;
  description: string;
  scope: "ALL" | "GROUPS" | "DEVICES";
  targets: string[];
  devicesCovered: number;
  kind: "ONE_OFF" | "RECURRING";
  cron: string | null;
  durationMinutes: number | null;
  startsAt: string | null;
  endsAt: string | null;
  until: string | null;
  enabled: boolean;
  suppressAlerts: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  /** End of the occurrence open now, if one is. */
  openUntil: string | null;
  expired: boolean;
  upcoming: { start: string; end: string }[];
  heldAlerts: number;
  /** Edit-form values: public device ids, UTC datetime-local strings. */
  form: { groupIds: string[]; deviceIds: string[]; startsAt: string; endsAt: string; until: string };
}

export interface SuppressionRow {
  id: string;
  windowName: string;
  windowDeleted: boolean;
  ruleName: string;
  metric: string;
  deviceName: string;
  count: number;
  firstAt: string;
  lastAt: string;
  detail: string | null;
}

const utc = (iso: string) => formatUtc(new Date(iso));

const SCOPES = { ALL: "All devices", GROUPS: "Device groups", DEVICES: "Specific devices" } as const;
const KINDS = { ONE_OFF: "One-off", RECURRING: "Recurring" } as const;

const PRESETS: [string, string][] = [
  ["0 2 * * *", "daily 02:00"],
  ["0 22 * * 6", "Saturday 22:00"],
  ["0 3 * * 0", "Sunday 03:00"],
  ["0 4 1 * *", "1st of the month 04:00"],
];

function timing(w: WindowRow) {
  if (w.kind === "ONE_OFF") return `${w.startsAt ? utc(w.startsAt) : "?"} → ${w.endsAt ? utc(w.endsAt) : "?"}`;
  return `${w.cron} for ${w.durationMinutes} min${w.until ? `, until ${utc(w.until)}` : ""}`;
}

function SaveButton({ editing }: { editing: boolean }) {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : editing ? "Save changes" : "Create window"}
    </Button>
  );
}

function WindowForm({
  editing,
  devices,
  groups,
  onDone,
}: {
  editing: WindowRow | null;
  devices: { deviceId: string; name: string }[];
  groups: { id: string; name: string; deviceCount: number }[];
  onDone: () => void;
}) {
  const [state, formAction] = React.useActionState<MaintenanceActionState, FormData>(
    async (prev, fd) => {
      const result = await saveWindowAction(prev, fd);
      if (result.ok) onDone();
      return result;
    },
    {},
  );
  const [scope, setScope] = React.useState<WindowRow["scope"]>(editing?.scope ?? "ALL");
  const [kind, setKind] = React.useState<WindowRow["kind"]>(editing?.kind ?? "ONE_OFF");
  const [groupIds, setGroupIds] = React.useState<string[]>(editing?.form.groupIds ?? []);
  const [deviceIds, setDeviceIds] = React.useState<string[]>(editing?.form.deviceIds ?? []);
  const [cron, setCron] = React.useState(editing?.cron ?? "0 2 * * *");
  const [duration, setDuration] = React.useState(String(editing?.durationMinutes ?? 60));
  const [preview, setPreview] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (kind !== "RECURRING") return;
    let cancelled = false;
    const timer = setTimeout(async () => {
      const r = await previewRecurringAction(cron, Number(duration) || 60);
      if (!cancelled) setPreview(r.error ? `✗ ${r.error}` : (r.preview ?? null));
    }, 400);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [kind, cron, duration]);

  const toggle = (list: string[], set: (v: string[]) => void, id: string) =>
    set(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);

  return (
    <form action={formAction} className="space-y-4">
      {editing && <input type="hidden" name="id" value={editing.id} />}
      <div className="flex flex-wrap gap-2">
        <Input
          name="name"
          defaultValue={editing?.name ?? ""}
          placeholder="Name (e.g. weekly kernel updates)"
          required
          maxLength={MAINTENANCE_LIMITS.nameMax}
          className="max-w-sm"
        />
        <Input
          name="description"
          defaultValue={editing?.description ?? ""}
          placeholder="What happens in it (optional)"
          maxLength={MAINTENANCE_LIMITS.descriptionMax}
          className="max-w-md flex-1"
        />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Select name="kind" value={kind} items={KINDS} onValueChange={(v) => v && setKind(v as WindowRow["kind"])}>
          <SelectTrigger size="sm" className="w-36" aria-label="Kind">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ONE_OFF">One-off</SelectItem>
            <SelectItem value="RECURRING">Recurring</SelectItem>
          </SelectContent>
        </Select>
        <span className="text-xs text-muted-foreground">All times are UTC.</span>
      </div>

      {kind === "ONE_OFF" ? (
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1 text-sm">
            Starts (UTC)
            <Input type="datetime-local" name="startsAt" defaultValue={editing?.form.startsAt ?? ""} required className="w-56" />
          </label>
          <label className="flex flex-col gap-1 text-sm">
            Ends (UTC)
            <Input type="datetime-local" name="endsAt" defaultValue={editing?.form.endsAt ?? ""} required className="w-56" />
          </label>
          <span className="pb-2 text-xs text-muted-foreground">
            At most {MAINTENANCE_LIMITS.maxOneOffMinutes / 1440} days.
          </span>
        </div>
      ) : (
        <div className="space-y-2">
          <div className="flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1 text-sm">
              Opens at (cron, UTC)
              <Input name="cron" value={cron} onChange={(e) => setCron(e.target.value)} required className="w-44 font-mono" />
            </label>
            <label className="flex flex-col gap-1 text-sm">
              For (minutes)
              <Input
                name="durationMinutes"
                type="number"
                min={MAINTENANCE_LIMITS.minDurationMinutes}
                max={MAINTENANCE_LIMITS.maxDurationMinutes}
                value={duration}
                onChange={(e) => setDuration(e.target.value)}
                required
                className="w-28"
              />
            </label>
            <label className="flex flex-col gap-1 text-sm">
              Until (optional, UTC)
              <Input type="datetime-local" name="until" defaultValue={editing?.form.until ?? ""} className="w-56" />
            </label>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {PRESETS.map(([expr, label]) => (
              <Button key={expr} type="button" size="sm" variant={cron === expr ? "default" : "outline"} onClick={() => setCron(expr)}>
                {label}
              </Button>
            ))}
          </div>
          {preview && (
            <p className={`text-xs ${preview.startsWith("✗") ? "text-destructive" : "text-muted-foreground"}`}>
              {preview.startsWith("✗") ? preview : `Next (UTC): ${preview}`}
            </p>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Select name="scope" value={scope} items={SCOPES} onValueChange={(v) => v && setScope(v as WindowRow["scope"])}>
          <SelectTrigger size="sm" className="w-44" aria-label="Covers">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">All devices</SelectItem>
            <SelectItem value="GROUPS">Device groups</SelectItem>
            <SelectItem value="DEVICES">Specific devices</SelectItem>
          </SelectContent>
        </Select>
        {scope === "GROUPS" && (
          <span className="text-xs text-muted-foreground">Group membership is read when the window is checked.</span>
        )}
      </div>

      {scope !== "ALL" && (
        <div className="grid gap-2 rounded-lg border p-3 sm:grid-cols-2 lg:grid-cols-3">
          {(scope === "GROUPS" ? groups : devices).length === 0 && (
            <p className="text-sm text-muted-foreground">{scope === "GROUPS" ? "No groups yet." : "No devices yet."}</p>
          )}
          {scope === "GROUPS"
            ? groups.map((g) => (
                <label key={g.id} className="flex cursor-pointer items-center gap-2 rounded-md p-1.5 text-sm hover:bg-accent/50">
                  <Checkbox
                    name="groupIds"
                    value={g.id}
                    checked={groupIds.includes(g.id)}
                    onCheckedChange={() => toggle(groupIds, setGroupIds, g.id)}
                  />
                  <span className="truncate">
                    {g.name} ({g.deviceCount})
                  </span>
                </label>
              ))
            : devices.map((d) => (
                <label key={d.deviceId} className="flex cursor-pointer items-center gap-2 rounded-md p-1.5 text-sm hover:bg-accent/50">
                  <Checkbox
                    name="deviceIds"
                    value={d.deviceId}
                    checked={deviceIds.includes(d.deviceId)}
                    onCheckedChange={() => toggle(deviceIds, setDeviceIds, d.deviceId)}
                  />
                  <span className="truncate">{d.name}</span>
                </label>
              ))}
        </div>
      )}

      <label className="flex items-start gap-2 text-sm">
        <Checkbox name="suppressAlerts" value="on" defaultChecked={editing?.suppressAlerts ?? true} className="mt-0.5" />
        <span>
          Hold back alerts while open
          <span className="block text-xs text-muted-foreground">
            Held-back alerts are recorded and fire when the window closes if still true. Turn off to use the window only for maintenance-only schedules and rollouts.
          </span>
        </span>
      </label>

      {state.error && (
        <p role="alert" className="text-sm text-destructive">
          {state.error}
        </p>
      )}
      <div className="flex gap-2">
        <SaveButton editing={editing !== null} />
        {editing && (
          <Button type="button" variant="outline" onClick={onDone}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  );
}

function statusBadge(w: WindowRow) {
  if (!w.enabled) return <Badge variant="secondary">disabled</Badge>;
  if (w.openUntil) return <Badge>open until {utc(w.openUntil).slice(11)}</Badge>;
  if (w.expired) return <Badge variant="secondary">ended</Badge>;
  return <Badge variant="outline">scheduled</Badge>;
}

export function MaintenanceManager({
  windows,
  suppressions,
  devices,
  groups,
  canManage,
}: {
  windows: WindowRow[];
  suppressions: SuppressionRow[];
  devices: { deviceId: string; name: string }[];
  groups: { id: string; name: string; deviceCount: number }[];
  canManage: boolean;
}) {
  const [editing, setEditing] = React.useState<WindowRow | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [pending, startTransition] = React.useTransition();
  const formRef = React.useRef<HTMLDivElement>(null);

  const run = (fn: () => Promise<MaintenanceActionState>) =>
    startTransition(async () => {
      const result = await fn();
      setError(result.error ?? null);
    });

  const open = windows.filter((w) => w.openUntil);

  return (
    <div className="space-y-6">
      {error && (
        <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {error}
        </p>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Open now ({open.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {open.length === 0 ? (
            <p className="text-sm text-muted-foreground">No maintenance window is open. Alerts notify as usual.</p>
          ) : (
            open.map((w) => (
              <div key={w.id} className="flex flex-wrap items-center gap-2 text-sm">
                <WrenchIcon className="size-4 shrink-0 text-amber-600" aria-hidden />
                <span className="font-medium">{w.name}</span>
                <span className="text-muted-foreground">
                  until {utc(w.openUntil!)} · {w.devicesCovered} device{w.devicesCovered === 1 ? "" : "s"} ·
                  opened by {w.createdBy}
                  {w.suppressAlerts ? " · alerts held back" : " · alerts not affected"}
                  {w.heldAlerts ? ` · ${w.heldAlerts} held so far` : ""}
                </span>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      {canManage && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{editing ? `Edit ${editing.name}` : "New maintenance window"}</CardTitle>
          </CardHeader>
          <CardContent ref={formRef}>
            <WindowForm
              key={editing?.id ?? "new"}
              editing={editing}
              devices={devices}
              groups={groups}
              onDone={() => setEditing(null)}
            />
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Windows ({windows.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {windows.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No maintenance windows yet. Devices and groups also have a &ldquo;Start maintenance now&rdquo; button.
            </p>
          ) : (
            windows.map((w) => (
              <div key={w.id} className="rounded-lg border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{w.name}</span>
                  {statusBadge(w)}
                  <Badge variant="outline">{KINDS[w.kind]}</Badge>
                  {w.suppressAlerts && <Badge variant="outline">holds back alerts</Badge>}
                  {canManage && (
                    <div className="ml-auto flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={pending}
                        onClick={() => {
                          setEditing(w);
                          formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
                        }}
                      >
                        Edit
                      </Button>
                      {w.kind === "ONE_OFF" && w.enabled && !w.expired && (
                        <Button size="sm" variant="outline" disabled={pending} onClick={() => run(() => setWindowStateAction(w.id, "end"))}>
                          End now
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={pending}
                        onClick={() => run(() => setWindowStateAction(w.id, w.enabled ? "disable" : "enable"))}
                      >
                        {w.enabled ? "Disable" : "Enable"}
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
                            <AlertDialogTitle>Delete {w.name}?</AlertDialogTitle>
                            <AlertDialogDescription>
                              The window stops applying at once. Its record of held-back alerts and the audit log stay.
                            </AlertDialogDescription>
                          </AlertDialogHeader>
                          <AlertDialogFooter>
                            <AlertDialogCancel>Cancel</AlertDialogCancel>
                            <AlertDialogAction variant="destructive" onClick={() => run(() => setWindowStateAction(w.id, "delete"))}>
                              Delete window
                            </AlertDialogAction>
                          </AlertDialogFooter>
                        </AlertDialogContent>
                      </AlertDialog>
                    </div>
                  )}
                </div>
                {w.description && <p className="mt-1 text-sm">{w.description}</p>}
                <p className="mt-1 text-xs text-muted-foreground">
                  <code>{timing(w)}</code> · {w.targets.join(", ")} ({w.devicesCovered} device{w.devicesCovered === 1 ? "" : "s"} now) · by{" "}
                  {w.createdBy}, {utc(w.createdAt)}
                  {w.heldAlerts ? ` · ${w.heldAlerts} alert${w.heldAlerts === 1 ? "" : "s"} held back` : ""}
                </p>
                {w.enabled && w.upcoming.length > 0 && (
                  <p className="mt-1 text-xs text-muted-foreground">
                    {w.upcoming.map((o) => `${utc(o.start)} → ${utc(o.end).slice(11)}`).join(" · ")}
                  </p>
                )}
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <SuppressionList suppressions={suppressions} />
    </div>
  );
}

/** Alert firings maintenance windows held back. Shared with the alerts page. */
export function SuppressionList({ suppressions }: { suppressions: SuppressionRow[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Alerts held back by maintenance ({suppressions.length})</CardTitle>
      </CardHeader>
      <CardContent className="space-y-1.5">
        {suppressions.length === 0 ? (
          <p className="text-sm text-muted-foreground">Nothing has been held back.</p>
        ) : (
          suppressions.map((s) => (
            <div key={s.id} className="flex flex-wrap items-baseline gap-x-2 text-sm">
              <span className="font-medium">{s.ruleName}</span>
              <span>on {s.deviceName}</span>
              <span className="text-xs text-muted-foreground">
                {s.count}× · last {utc(s.lastAt)} · window {s.windowName}
                {s.windowDeleted ? " (deleted)" : ""}
                {s.detail ? ` · ${s.detail}` : ""}
              </span>
            </div>
          ))
        )}
      </CardContent>
    </Card>
  );
}
