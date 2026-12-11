"use client";

import { useEffect, useMemo, useRef, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { refreshFactsAction } from "@/app/_actions/devices";
import { useEventStream } from "@/components/realtime/event-stream";
import { PatchActions } from "@/components/patches/patch-actions";

export interface InventoryData {
  packageManager: string | null;
  packagesTotal: number;
  pendingUpdates: number;
  securityUpdates: number;
  /** Null when the host gives no reliable signal. */
  rebootRequired: boolean | null;
  packages: { name: string; version: string }[];
  updates: { name: string; current?: string; available?: string; security?: boolean }[];
  services: { name: string; active: string; sub: string; description?: string }[];
  listeners: { proto: string; address: string; port: number; process?: string }[];
  errors: Record<string, string> | null;
  truncated: boolean;
  collectedAt: string | null;
  requestedAt: string | null;
}

/** Long lists render only this many rows; the filter narrows the rest. */
const ROW_LIMIT = 300;

function matches(query: string, ...values: (string | number | undefined)[]) {
  if (!query) return true;
  const q = query.toLowerCase();
  return values.some((v) => v !== undefined && String(v).toLowerCase().includes(q));
}

function Limited({ shown, total }: { shown: number; total: number }) {
  if (shown >= total) return null;
  return (
    <p className="pt-2 text-xs text-muted-foreground">
      Showing {shown} of {total}. Use the filter to find the rest.
    </p>
  );
}

function SectionError({ message }: { message?: string }) {
  if (!message) return null;
  return (
    <p className="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-xs">
      Not collected: {message}
    </p>
  );
}

export function DeviceInventory({
  deviceId,
  online,
  inventory,
  canRefresh,
  canPatch = false,
  deviceName,
}: {
  deviceId: string;
  online: boolean;
  inventory: InventoryData | null;
  canRefresh: boolean;
  canPatch?: boolean;
  deviceName?: string;
}) {
  const router = useRouter();
  const { facts: liveFacts } = useEventStream();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string | null>(null);
  const [waiting, setWaiting] = useState(false);
  const [query, setQuery] = useState("");

  // The SSE event carries only a summary; reload the page data when a newer
  // collection lands than the one rendered.
  const live = liveFacts[deviceId];
  const renderedAt = inventory?.collectedAt ?? null;
  const lastRefreshed = useRef<string | null>(null);
  useEffect(() => {
    if (!live) return;
    if (renderedAt && live.collectedAt <= renderedAt) return;
    if (lastRefreshed.current === live.collectedAt) return;
    lastRefreshed.current = live.collectedAt;
    setWaiting(false);
    router.refresh();
  }, [live, renderedAt, router]);

  const refresh = () => {
    setError(null);
    startTransition(async () => {
      const result = await refreshFactsAction(deviceId);
      if (!result.ok) setError(result.error ?? "Refresh failed");
      else setWaiting(true);
    });
  };

  const filtered = useMemo(() => {
    const inv = inventory;
    return {
      updates: (inv?.updates ?? []).filter((u) => matches(query, u.name, u.available, u.current)),
      services: (inv?.services ?? []).filter((s) => matches(query, s.name, s.description, s.active, s.sub)),
      listeners: (inv?.listeners ?? []).filter((l) => matches(query, l.address, l.port, l.process, l.proto)),
      packages: (inv?.packages ?? []).filter((p) => matches(query, p.name, p.version)),
    };
  }, [inventory, query]);

  const collected = inventory?.collectedAt;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        {collected ? (
          <>
            <Badge variant={inventory!.securityUpdates > 0 ? "destructive" : "secondary"}>
              {inventory!.securityUpdates} security update
              {inventory!.securityUpdates === 1 ? "" : "s"}
            </Badge>
            <Badge variant="outline">
              {inventory!.pendingUpdates} pending update
              {inventory!.pendingUpdates === 1 ? "" : "s"}
            </Badge>
            {inventory!.rebootRequired && (
              <Badge variant="destructive">reboot required</Badge>
            )}
            <Badge variant="outline">
              {inventory!.packagesTotal} packages
              {inventory!.packageManager ? ` (${inventory!.packageManager})` : ""}
            </Badge>
            <span className="text-xs text-muted-foreground">
              collected {new Date(collected).toLocaleString()}
            </span>
          </>
        ) : (
          <span className="text-sm text-muted-foreground">
            No inventory yet. It is collected automatically once the device is
            online, and refreshed every 6 hours.
          </span>
        )}
        <div className="ml-auto flex items-center gap-2">
          {waiting && (
            <span className="text-xs text-muted-foreground">Waiting for the agent…</span>
          )}
          {canRefresh && (
            <Button
              size="sm"
              variant="outline"
              onClick={refresh}
              disabled={pending || !online}
              title={online ? undefined : "The device is offline"}
            >
              {pending ? "Requesting…" : "Refresh"}
            </Button>
          )}
        </div>
      </div>

      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}

      {canPatch && collected && (
        <PatchActions
          deviceIds={[deviceId]}
          targetLabel={deviceName ?? deviceId}
          disabled={!online}
        />
      )}

      {inventory?.truncated && (
        <p className="text-xs text-muted-foreground">
          Some lists were shortened by the agent to fit the broker&apos;s
          message size limit. Counts above are complete.
        </p>
      )}

      {collected && (
        <>
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by name, version, port or process"
            className="max-w-sm"
            aria-label="Filter inventory"
          />
          <Tabs defaultValue="updates">
            <TabsList>
              <TabsTrigger value="updates">Updates ({filtered.updates.length})</TabsTrigger>
              <TabsTrigger value="ports">Ports ({filtered.listeners.length})</TabsTrigger>
              <TabsTrigger value="services">Services ({filtered.services.length})</TabsTrigger>
              <TabsTrigger value="packages">Packages ({filtered.packages.length})</TabsTrigger>
            </TabsList>

            <TabsContent value="updates" className="space-y-2">
              <SectionError message={inventory?.errors?.updates} />
              {filtered.updates.length === 0 ? (
                <p className="py-4 text-muted-foreground">
                  {query ? "Nothing matches the filter." : "No pending updates in the local package cache."}
                </p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Package</TableHead>
                      <TableHead>Installed</TableHead>
                      <TableHead>Available</TableHead>
                      <TableHead />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filtered.updates.slice(0, ROW_LIMIT).map((u, i) => (
                      <TableRow key={`${u.name}-${i}`}>
                        <TableCell className="font-mono text-xs">{u.name}</TableCell>
                        <TableCell className="font-mono text-xs">{u.current ?? "—"}</TableCell>
                        <TableCell className="font-mono text-xs">{u.available ?? "—"}</TableCell>
                        <TableCell>
                          {u.security && <Badge variant="destructive">security</Badge>}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
              <Limited shown={Math.min(ROW_LIMIT, filtered.updates.length)} total={filtered.updates.length} />
              <p className="text-xs text-muted-foreground">
                Read from the host&apos;s package cache without refreshing it, so
                the list is as current as the host&apos;s last <code>apt update</code>{" "}
                or <code>dnf makecache</code>.
              </p>
            </TabsContent>

            <TabsContent value="ports" className="space-y-2">
              <SectionError message={inventory?.errors?.listeners} />
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Proto</TableHead>
                    <TableHead>Address</TableHead>
                    <TableHead>Port</TableHead>
                    <TableHead>Process</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.listeners.slice(0, ROW_LIMIT).map((l, i) => (
                    <TableRow key={`${l.proto}-${l.address}-${l.port}-${i}`}>
                      <TableCell>{l.proto}</TableCell>
                      <TableCell className="font-mono text-xs">{l.address}</TableCell>
                      <TableCell className="font-mono text-xs">{l.port}</TableCell>
                      <TableCell className="text-xs">{l.process ?? "—"}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <Limited shown={Math.min(ROW_LIMIT, filtered.listeners.length)} total={filtered.listeners.length} />
            </TabsContent>

            <TabsContent value="services" className="space-y-2">
              <SectionError message={inventory?.errors?.services} />
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Service</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead>Description</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.services.slice(0, ROW_LIMIT).map((s) => (
                    <TableRow key={s.name}>
                      <TableCell className="font-mono text-xs">{s.name}</TableCell>
                      <TableCell>
                        <Badge
                          variant={
                            s.active === "failed"
                              ? "destructive"
                              : s.active === "active"
                                ? "secondary"
                                : "outline"
                          }
                        >
                          {s.active}/{s.sub}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {s.description}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <Limited shown={Math.min(ROW_LIMIT, filtered.services.length)} total={filtered.services.length} />
            </TabsContent>

            <TabsContent value="packages" className="space-y-2">
              <SectionError message={inventory?.errors?.packages} />
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Package</TableHead>
                    <TableHead>Version</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.packages.slice(0, ROW_LIMIT).map((p, i) => (
                    // rpm lists every installed kernel under the same name.
                    <TableRow key={`${p.name}-${p.version}-${i}`}>
                      <TableCell className="font-mono text-xs">{p.name}</TableCell>
                      <TableCell className="font-mono text-xs">{p.version}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <Limited shown={Math.min(ROW_LIMIT, filtered.packages.length)} total={filtered.packages.length} />
            </TabsContent>
          </Tabs>
        </>
      )}
    </div>
  );
}
