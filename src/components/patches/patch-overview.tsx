"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useEventStream } from "@/components/realtime/event-stream";
import { PatchActions } from "./patch-actions";

export interface PatchDeviceRow {
  deviceId: string;
  name: string;
  status: string;
  os: string | null;
  groupId: string | null;
  packageManager: string | null;
  /** Null until the first inventory lands. */
  pendingUpdates: number | null;
  securityUpdates: number | null;
  /** Null when unknown. */
  rebootRequired: boolean | null;
  collectedAt: string | null;
  updatesError: string | null;
}

export interface PatchGroupOption {
  id: string;
  name: string;
  deviceCount: number;
}

/** Inventory is refreshed every 6h; a day without one means something is off. */
const STALE_MS = 24 * 60 * 60_000;

const SHOW = {
  all: "All devices",
  security: "With security updates",
  pending: "With any updates",
  reboot: "Reboot required",
  stale: "No recent inventory",
} as const;
type Show = keyof typeof SHOW;

const ALL_GROUPS = "__all__";

export function PatchOverview({
  devices,
  groups,
  canPatch,
}: {
  devices: PatchDeviceRow[];
  groups: PatchGroupOption[];
  canPatch: boolean;
}) {
  const { status: liveStatus, facts: liveFacts } = useEventStream();
  const [query, setQuery] = useState("");
  const [show, setShow] = useState<Show>("all");
  const [group, setGroup] = useState(ALL_GROUPS);
  const [onlineOnly, setOnlineOnly] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  // Read once per render pass for the staleness filter, not per row.
  const [now] = useState(() => Date.now());

  // Live events win over the server render: a collection that lands after a
  // patch run updates the counts without a reload.
  const rows = useMemo(
    () =>
      devices.map((d) => {
        const facts = liveFacts[d.deviceId];
        const status = liveStatus[d.deviceId]?.status ?? d.status;
        if (!facts || (d.collectedAt && facts.collectedAt <= d.collectedAt)) {
          return { ...d, status };
        }
        return {
          ...d,
          status,
          pendingUpdates: facts.pendingUpdates,
          securityUpdates: facts.securityUpdates,
          rebootRequired: facts.rebootRequired,
          collectedAt: facts.collectedAt,
        };
      }),
    [devices, liveFacts, liveStatus],
  );

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter((d) => {
      if (q && ![d.name, d.deviceId, d.os ?? "", d.packageManager ?? ""].some((v) => v.toLowerCase().includes(q))) {
        return false;
      }
      if (group !== ALL_GROUPS && d.groupId !== group) return false;
      if (onlineOnly && d.status !== "ONLINE") return false;
      switch (show) {
        case "security":
          return (d.securityUpdates ?? 0) > 0;
        case "pending":
          return (d.pendingUpdates ?? 0) > 0;
        case "reboot":
          return d.rebootRequired === true;
        case "stale":
          return !d.collectedAt || now - Date.parse(d.collectedAt) > STALE_MS;
        default:
          return true;
      }
    });
  }, [rows, query, group, onlineOnly, show, now]);

  const totals = useMemo(() => {
    let securityDevices = 0;
    let securityPackages = 0;
    let pendingDevices = 0;
    let reboot = 0;
    let noInventory = 0;
    for (const d of rows) {
      if ((d.securityUpdates ?? 0) > 0) securityDevices += 1;
      securityPackages += d.securityUpdates ?? 0;
      if ((d.pendingUpdates ?? 0) > 0) pendingDevices += 1;
      if (d.rebootRequired) reboot += 1;
      if (!d.collectedAt) noInventory += 1;
    }
    return { securityDevices, securityPackages, pendingDevices, reboot, noInventory };
  }, [rows]);

  // Selection is kept to what is on screen, so a filter change cannot leave
  // hidden devices selected for a patch run.
  const visibleIds = new Set(visible.map((d) => d.deviceId));
  const chosen = [...selected].filter((id) => visibleIds.has(id));
  const allChosen = visible.length > 0 && chosen.length === visible.length;

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const names = Object.fromEntries(devices.map((d) => [d.deviceId, d.name]));
  const targetLabel =
    chosen.length === 1
      ? (names[chosen[0]!] ?? "1 device")
      : `${chosen.length} devices`;

  const groupLabels: Record<string, string> = {
    [ALL_GROUPS]: "All groups",
    ...Object.fromEntries(groups.map((g) => [g.id, g.name])),
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat
          label="Devices with security updates"
          value={totals.securityDevices}
          detail={`${totals.securityPackages} package${totals.securityPackages === 1 ? "" : "s"} in total`}
          alert={totals.securityDevices > 0}
        />
        <Stat label="Devices with any updates" value={totals.pendingDevices} />
        <Stat label="Reboot required" value={totals.reboot} alert={totals.reboot > 0} />
        <Stat
          label="No inventory yet"
          value={totals.noInventory}
          detail="Collected once a device is online"
        />
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Devices</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by name, OS or package manager"
              className="max-w-xs"
              aria-label="Filter devices"
            />
            <Select value={show} items={SHOW} onValueChange={(v) => v && setShow(v as Show)}>
              <SelectTrigger className="w-52" size="sm" aria-label="Show">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(SHOW) as Show[]).map((k) => (
                  <SelectItem key={k} value={k}>
                    {SHOW[k]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {groups.length > 0 && (
              <Select value={group} items={groupLabels} onValueChange={(v) => v && setGroup(v)}>
                <SelectTrigger className="w-44" size="sm" aria-label="Group">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL_GROUPS}>All groups</SelectItem>
                  {groups.map((g) => (
                    <SelectItem key={g.id} value={g.id}>
                      {g.name} ({g.deviceCount})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={onlineOnly} onCheckedChange={(v) => setOnlineOnly(Boolean(v))} />
              Online only
            </label>
          </div>

          {canPatch && (
            <div className="flex flex-wrap items-start gap-3 rounded-lg border bg-muted/30 p-3">
              <span className="pt-1 text-sm">
                {chosen.length === 0
                  ? "Select devices to install updates."
                  : `${chosen.length} selected`}
              </span>
              <PatchActions
                deviceIds={chosen}
                targetLabel={targetLabel}
                names={names}
                onDispatched={() => setSelected(new Set())}
              />
            </div>
          )}

          {visible.length === 0 ? (
            <p className="py-4 text-sm text-muted-foreground">
              {devices.length === 0 ? "No devices yet." : "No device matches the filters."}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  {canPatch && (
                    <TableHead className="w-8">
                      <Checkbox
                        checked={allChosen}
                        indeterminate={chosen.length > 0 && !allChosen}
                        onCheckedChange={() =>
                          setSelected(allChosen ? new Set() : new Set(visible.map((d) => d.deviceId)))
                        }
                        aria-label="Select all shown devices"
                      />
                    </TableHead>
                  )}
                  <TableHead>Device</TableHead>
                  <TableHead>Package manager</TableHead>
                  <TableHead className="text-right">Security</TableHead>
                  <TableHead className="text-right">Pending</TableHead>
                  <TableHead>Reboot</TableHead>
                  <TableHead>Collected</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visible.map((d) => {
                  const online = d.status === "ONLINE";
                  return (
                    <TableRow key={d.deviceId}>
                      {canPatch && (
                        <TableCell>
                          <Checkbox
                            checked={selected.has(d.deviceId)}
                            onCheckedChange={() => toggle(d.deviceId)}
                            aria-label={`Select ${d.name}`}
                          />
                        </TableCell>
                      )}
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span
                            className={`size-2 shrink-0 rounded-full ${online ? "bg-emerald-500" : "bg-muted-foreground/40"}`}
                            aria-label={online ? "online" : "offline"}
                          />
                          <Link
                            href={`/dashboard/devices/${encodeURIComponent(d.deviceId)}`}
                            className="font-medium hover:underline"
                          >
                            {d.name}
                          </Link>
                        </div>
                        {d.os && <p className="pl-4 text-xs text-muted-foreground">{d.os}</p>}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {d.packageManager ?? "—"}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {d.securityUpdates === null ? (
                          "—"
                        ) : d.securityUpdates > 0 ? (
                          <Badge variant="destructive">{d.securityUpdates}</Badge>
                        ) : (
                          "0"
                        )}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {d.pendingUpdates ?? "—"}
                        {d.updatesError && (
                          <span className="block text-xs text-amber-600" title={d.updatesError}>
                            not collected
                          </span>
                        )}
                      </TableCell>
                      <TableCell>
                        <RebootBadge value={d.rebootRequired} known={Boolean(d.collectedAt)} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        {d.collectedAt ? new Date(d.collectedAt).toLocaleString() : "never"}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
          <p className="text-xs text-muted-foreground">
            Counts come from each host&apos;s package cache as of its last
            inventory. Security-only installs use the apt -security pocket,
            dnf/yum <code>--security</code> or zypper security patches, so they
            depend on the repositories publishing advisory data. Alpine has no
            security channel and only supports installing all updates.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}

export function RebootBadge({ value, known }: { value: boolean | null; known: boolean }) {
  if (!known) return <span className="text-xs text-muted-foreground">—</span>;
  if (value === true) return <Badge variant="destructive">required</Badge>;
  if (value === false) return <span className="text-xs text-muted-foreground">no</span>;
  return (
    <span
      className="text-xs text-muted-foreground"
      title="The host has no reliable reboot signal (no /var/run/reboot-required hook or needs-restarting)."
    >
      unknown
    </span>
  );
}

function Stat({
  label,
  value,
  detail,
  alert = false,
}: {
  label: string;
  value: number;
  detail?: string;
  alert?: boolean;
}) {
  return (
    <Card size="sm">
      <CardContent>
        <p className="text-xs text-muted-foreground">{label}</p>
        <p className={`text-2xl font-semibold tabular-nums ${alert ? "text-destructive" : ""}`}>
          {value}
        </p>
        {detail && <p className="text-xs text-muted-foreground">{detail}</p>}
      </CardContent>
    </Card>
  );
}
