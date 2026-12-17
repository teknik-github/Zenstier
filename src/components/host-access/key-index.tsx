"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { revokeKeyAction } from "@/app/_actions/host-access";
import { AddKeyDialog, OutcomeNotice, useAccessChange } from "./access-change";

interface Location {
  deviceId: string;
  deviceName: string;
  online: boolean;
  user: string;
  file: string;
  comment: string;
  options: string[];
  root: boolean;
}

export interface IndexedKeyView {
  fingerprint: string;
  type: string;
  comments: string[];
  locations: Location[];
}

export interface IndexDevice {
  deviceId: string;
  name: string;
  online: boolean;
  reported: boolean;
  truncated: boolean;
  collectedAt: string | null;
}

export function KeyIndex({
  keys,
  devices,
  canManage,
  initialQuery,
}: {
  keys: IndexedKeyView[];
  devices: IndexDevice[];
  canManage: boolean;
  initialQuery: string;
}) {
  const [query, setQuery] = useState(initialQuery);
  const [open, setOpen] = useState<string | null>(initialQuery.startsWith("SHA256:") ? initialQuery : null);
  const [adding, setAdding] = useState(false);
  const change = useAccessChange();

  const names = useMemo(() => Object.fromEntries(devices.map((d) => [d.deviceId, d.name])), [devices]);
  const q = query.trim().toLowerCase();
  const shown = useMemo(
    () =>
      q
        ? keys.filter(
            (k) =>
              k.fingerprint.toLowerCase().includes(q) ||
              k.comments.some((c) => c.toLowerCase().includes(q)) ||
              k.locations.some((l) => l.user.toLowerCase().includes(q) || l.deviceName.toLowerCase().includes(q)),
          )
        : keys,
    [keys, q],
  );

  const reporting = devices.filter((d) => d.reported);
  const rootKeys = keys.filter((k) => k.locations.some((l) => l.root)).length;
  const accounts = new Set(keys.flatMap((k) => k.locations.map((l) => `${l.deviceId}:${l.user}`))).size;
  const loginUsers = [...new Set(keys.flatMap((k) => k.locations.map((l) => l.user)))].sort();

  const revoke = (k: IndexedKeyView, loc: Location | null) => {
    const label = k.comments[0] ? `${k.comments[0]} (${k.fingerprint.slice(0, 20)}…)` : k.fingerprint;
    change.run(
      loc
        ? `Removing ${label} from ${loc.user} on ${loc.deviceName}`
        : `Removing ${label} from every account on every device that carries it (${k.locations.length})`,
      (confirm) =>
        revokeKeyAction({
          fingerprint: k.fingerprint,
          deviceIds: loc ? [loc.deviceId] : null,
          users: loc ? [loc.user] : [],
          confirm,
        }),
    );
  };

  const stat = (label: string, value: number, bad = false) => (
    <div className="rounded-lg border p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={`text-2xl font-semibold tabular-nums ${bad && value > 0 ? "text-destructive" : ""}`}>{value}</p>
    </div>
  );

  return (
    <>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {stat("Devices reporting", reporting.length)}
        {stat("Distinct keys", keys.length)}
        {stat("Accounts with keys", accounts)}
        {stat("Keys that log in as root", rootKeys, true)}
      </div>

      {devices.length > reporting.length && (
        <p className="text-sm text-muted-foreground">
          {devices.length - reporting.length} device{devices.length - reporting.length === 1 ? " has" : "s have"} not
          reported SSH keys (older agent or no inventory yet), so this list may be incomplete.
        </p>
      )}

      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <CardTitle className="text-base">Authorized keys</CardTitle>
          <div className="flex gap-2">
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search fingerprint, comment, account or device"
              className="h-8 w-80"
              aria-label="Search keys"
            />
            {canManage && (
              <Button size="sm" onClick={() => setAdding(true)} disabled={!devices.some((d) => d.online)}>
                Add key to devices
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <OutcomeNotice outcome={change.outcome} names={names} />
          {change.dialog}
          {shown.length === 0 ? (
            <p className="text-sm text-muted-foreground">{keys.length ? "No key matches." : "No keys reported."}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Key</TableHead>
                  <TableHead>Comment</TableHead>
                  <TableHead>Hosts</TableHead>
                  <TableHead>Accounts</TableHead>
                  {canManage && <TableHead />}
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.map((k) => {
                  const hosts = new Set(k.locations.map((l) => l.deviceId)).size;
                  const users = [...new Set(k.locations.map((l) => l.user))];
                  const expanded = open === k.fingerprint;
                  return [
                    <TableRow key={k.fingerprint} className="cursor-pointer" onClick={() => setOpen(expanded ? null : k.fingerprint)}>
                      <TableCell className="font-mono text-xs">
                        {k.fingerprint}
                        <span className="ml-1 text-muted-foreground">{k.type}</span>
                      </TableCell>
                      <TableCell className="max-w-56 truncate text-xs" title={k.comments.join(", ")}>
                        {k.comments.join(", ") || "—"}
                      </TableCell>
                      <TableCell className="text-xs tabular-nums">{hosts}</TableCell>
                      <TableCell className="text-xs">
                        {users.slice(0, 4).join(", ")}
                        {users.length > 4 ? ` +${users.length - 4}` : ""}
                        {k.locations.some((l) => l.root) && <Badge variant="destructive" className="ml-2">root</Badge>}
                      </TableCell>
                      {canManage && (
                        <TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
                          <Button size="xs" variant="ghost" disabled={change.pending} onClick={() => revoke(k, null)}>
                            Revoke everywhere
                          </Button>
                        </TableCell>
                      )}
                    </TableRow>,
                    expanded && (
                      <TableRow key={`${k.fingerprint}-where`}>
                        <TableCell colSpan={canManage ? 5 : 4} className="bg-muted/30">
                          <Table>
                            <TableBody>
                              {k.locations.map((l) => (
                                <TableRow key={`${l.deviceId}:${l.file}:${l.user}`}>
                                  <TableCell className="text-xs">
                                    <Link href={`/dashboard/devices/${l.deviceId}?tab=access`} className="hover:underline">
                                      {l.deviceName}
                                    </Link>
                                    {!l.online && <span className="ml-1 text-muted-foreground">offline</span>}
                                  </TableCell>
                                  <TableCell className="font-mono text-xs">
                                    {l.user}
                                    {l.root && <Badge variant="destructive" className="ml-2">root</Badge>}
                                  </TableCell>
                                  <TableCell className="font-mono text-xs text-muted-foreground">{l.file}</TableCell>
                                  <TableCell className="max-w-48 truncate font-mono text-xs" title={l.options.join(",")}>
                                    {l.options.join(",") || "no restrictions"}
                                  </TableCell>
                                  {canManage && (
                                    <TableCell className="text-right">
                                      <Button
                                        size="xs"
                                        variant="ghost"
                                        disabled={!l.online || change.pending}
                                        onClick={() => revoke(k, l)}
                                      >
                                        Revoke here
                                      </Button>
                                    </TableCell>
                                  )}
                                </TableRow>
                              ))}
                            </TableBody>
                          </Table>
                        </TableCell>
                      </TableRow>
                    ),
                  ];
                })}
              </TableBody>
            </Table>
          )}
          <p className="text-xs text-muted-foreground">
            From each device&apos;s last inventory. Keys served by an AuthorizedKeysCommand, or in files sshd is not
            configured to read, are not listed. Revoking sends a script through the normal command path, so role
            allowlists and the approval policy apply.
          </p>
        </CardContent>
      </Card>

      {adding && (
        <AddKeyDialog
          devices={devices
            .filter((d) => d.reported)
            .map((d) => ({ deviceId: d.deviceId, name: d.name, online: d.online }))}
          users={loginUsers}
          onClose={() => setAdding(false)}
        />
      )}
    </>
  );
}
