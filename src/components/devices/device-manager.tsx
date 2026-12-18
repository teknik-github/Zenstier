"use client";

import Link from "next/link";
import { useActionState, useState, useTransition } from "react";
import { useFormStatus } from "react-dom";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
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
  createDeviceAction,
  revokeDeviceAction,
  deleteDeviceAction,
  type CreateDeviceState,
} from "@/app/_actions/devices";
import { useEventStream } from "@/components/realtime/event-stream";
import { MaintenanceBadge } from "@/components/maintenance/maintenance-badge";

export interface DeviceRow {
  deviceId: string;
  name: string;
  status: string;
  lastSeenAt: string | null;
  hostname: string | null;
  osName: string | null;
  osVersion: string | null;
  kernel: string | null;
  arch: string | null;
  agentVersion: string | null;
  enrolled: boolean;
  /** Broadcast group membership, used to expand a group into its devices. */
  groupId?: string | null;
  /** From the last inventory collection; null until one has landed. */
  securityUpdates?: number | null;
  rebootRequired?: boolean | null;
  /** End of the maintenance window the device is in now, if any (ISO). */
  maintenanceUntil?: string | null;
  /** Most recent stored sample; live SSE updates supersede it. */
  metrics?: {
    cpuPercent: number;
    memPercent: number;
    diskPercent: number;
    load1: number;
    uptimeSec: number;
    processes: number;
    recordedAt: string;
  } | null;
}

function AddButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Provisioning…" : "Add device"}
    </Button>
  );
}

function EnrollmentInstructions({
  token,
  deviceId,
  serverUrl,
  serverPins,
}: {
  token: string;
  deviceId: string;
  serverUrl: string;
  /** Pins the enrollment request itself must see; https only. */
  serverPins: string[];
}) {
  const [copied, setCopied] = useState(false);
  // The agent refuses plain http and unpinned https unless told otherwise,
  // so the command says which risk it takes, and the notice below explains.
  const https = serverUrl.startsWith("https://");
  const transportFlags = https
    ? serverPins.length > 0
      ? serverPins.map((p) => ` --server-pin ${p}`).join("")
      : " --insecure-no-pin"
    : " --insecure-http";
  // The token goes in on stdin, not argv, where every local user could read
  // it (ps) and sudo would log it. The leading space keeps the line out of
  // shell history where HISTCONTROL ignores space-prefixed commands.
  const command = ` printf '%s\n' '${token}' | sudo zenstier enroll --token - --server ${serverUrl}${transportFlags}`;
  const transportWarning = !https
    ? "This dashboard is on plain http, so the enrollment answer (broker, CA and command-signing key) is not authenticated: anyone on the network path could take over the host. Serve the dashboard over https and set AGENT_TLS_SERVER_CERT_FILE before enrolling production hosts."
    : serverPins.length === 0
      ? "No dashboard pin is configured (AGENT_TLS_SERVER_PINS or AGENT_TLS_SERVER_CERT_FILE), so any certificate a public CA issues for this name would be accepted."
      : null;

  return (
    <div className="space-y-3 rounded-lg border border-amber-500/40 bg-amber-500/5 p-4">
      <div className="flex items-start gap-2">
        <Badge variant="secondary">{deviceId}</Badge>
        <p className="text-sm font-medium">
          Copy this now — the token is shown only once.
        </p>
      </div>
      <pre className="overflow-x-auto rounded bg-muted p-3 text-xs">
        <code>{command}</code>
      </pre>
      {transportWarning && (
        <p className="text-xs text-amber-700 dark:text-amber-400">{transportWarning}</p>
      )}
      <p className="text-xs text-muted-foreground">
        The token is passed on stdin so it never appears in <code>ps</code> or sudo&apos;s log.
        To install with <code>install.sh</code>, save it to a root-only file and pass{" "}
        <code>--token-file</code>.
      </p>
      <p className="text-xs text-muted-foreground">
        Add <code>--restricted</code> for a monitoring-only host: the agent then refuses shell
        commands, terminals and file transfers whatever the dashboard asks.
      </p>
      <Button
        size="sm"
        variant="outline"
        onClick={() => {
          void navigator.clipboard.writeText(command);
          setCopied(true);
          setTimeout(() => setCopied(false), 2000);
        }}
      >
        {copied ? "Copied" : "Copy install command"}
      </Button>
    </div>
  );
}

function ConfirmAction({
  title,
  description,
  confirmLabel,
  trigger,
  onConfirm,
  destructive = false,
  disabled = false,
}: {
  title: string;
  description: string;
  confirmLabel: string;
  trigger: React.ReactElement;
  onConfirm: () => void;
  destructive?: boolean;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);

  return (
    <AlertDialog open={open} onOpenChange={setOpen}>
      <AlertDialogTrigger disabled={disabled} render={trigger} />
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant={destructive ? "destructive" : "default"}
            onClick={() => {
              setOpen(false);
              onConfirm();
            }}
          >
            {confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function DeviceList({
  devices,
  canRevoke,
  canDelete,
}: {
  devices: DeviceRow[];
  canRevoke: boolean;
  canDelete: boolean;
}) {
  const { status: liveStatus, facts: liveFacts } = useEventStream();
  const [pending, startTransition] = useTransition();
  const [actionError, setActionError] = useState<string | null>(null);

  if (devices.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        No devices yet. Add one above to generate an enrollment token.
      </p>
    );
  }

  return (
    <div className="space-y-2">
      {actionError && (
        <p role="alert" className="text-sm text-destructive">
          {actionError}
        </p>
      )}
      {devices.map((device) => {
        const live = liveStatus[device.deviceId];
        const status = live?.status ?? device.status;
        const isOnline = status === "ONLINE";
        const lastSeen = live?.lastSeenAt ?? device.lastSeenAt;

        return (
          <div
            key={device.deviceId}
            className="flex flex-wrap items-center gap-3 rounded-lg border p-3"
          >
            <span
              className={`size-2.5 shrink-0 rounded-full ${
                isOnline ? "bg-emerald-500" : "bg-muted-foreground/40"
              }`}
              aria-label={isOnline ? "online" : "offline"}
            />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <Link
                  href={`/dashboard/devices/${encodeURIComponent(device.deviceId)}`}
                  className="truncate font-medium hover:underline"
                >
                  {device.name}
                </Link>
                {(() => {
                  const security =
                    liveFacts[device.deviceId]?.securityUpdates ?? device.securityUpdates;
                  return security ? (
                    <Badge variant="destructive" className="text-xs">
                      {security} security update{security === 1 ? "" : "s"}
                    </Badge>
                  ) : null;
                })()}
                {(liveFacts[device.deviceId]
                  ? liveFacts[device.deviceId]!.rebootRequired
                  : device.rebootRequired) && (
                  <Badge variant="outline" className="text-xs">
                    reboot required
                  </Badge>
                )}
                {!device.enrolled && (
                  <Badge variant="outline" className="text-xs">
                    awaiting enrollment
                  </Badge>
                )}
                {device.maintenanceUntil && (
                  <MaintenanceBadge until={device.maintenanceUntil} />
                )}
              </div>
              <p className="truncate text-xs text-muted-foreground">
                <code>{device.deviceId}</code>
                {device.osName && ` · ${device.osName} ${device.osVersion ?? ""}`}
                {device.arch && ` · ${device.arch}`}
                {device.kernel && ` · ${device.kernel}`}
              </p>
            </div>
            <div className="text-right text-xs text-muted-foreground">
              <p>{isOnline ? "Online" : "Offline"}</p>
              {lastSeen && (
                <p>last seen {new Date(lastSeen).toLocaleString()}</p>
              )}
            </div>
            <div className="flex gap-2">
              {canRevoke && (
              <ConfirmAction
                title={`Revoke access for ${device.name}?`}
                description="The device is disconnected from the broker immediately and its credentials stop working. The device stays listed and can be re-enrolled with a new token."
                confirmLabel="Revoke access"
                disabled={pending}
                onConfirm={() =>
                  startTransition(async () => {
                    const result = await revokeDeviceAction(device.deviceId);
                    setActionError(result.ok ? null : (result.error ?? "Revoke failed"));
                  })
                }
                trigger={
                  <Button size="sm" variant="outline" disabled={pending}>
                    Revoke
                  </Button>
                }
              />
              )}
              {canDelete && (
              <ConfirmAction
                title={`Delete ${device.name}?`}
                description="Credentials are revoked immediately and the device, its command history and its metrics are permanently removed. This cannot be undone."
                confirmLabel="Delete device"
                destructive
                disabled={pending}
                onConfirm={() =>
                  startTransition(async () => {
                    const result = await deleteDeviceAction(device.deviceId);
                    setActionError(result.ok ? null : (result.error ?? "Delete failed"));
                  })
                }
                trigger={
                  <Button size="sm" variant="destructive" disabled={pending}>
                    Delete
                  </Button>
                }
              />
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function DeviceManager({
  devices,
  serverUrl,
  serverPins = [],
  canCreate,
  canRevoke,
  canDelete,
}: {
  devices: DeviceRow[];
  serverUrl: string;
  serverPins?: string[];
  canCreate: boolean;
  canRevoke: boolean;
  canDelete: boolean;
}) {
  const [state, formAction] = useActionState<CreateDeviceState, FormData>(
    createDeviceAction,
    {},
  );

  return (
    <div className="space-y-6">
        {canCreate && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Enroll a new device</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <form action={formAction} className="flex flex-wrap gap-2">
              <Input
                name="name"
                placeholder="Device name (e.g. web-01)"
                required
                className="max-w-xs"
              />
              <Input
                name="label"
                placeholder="Note (optional)"
                className="max-w-xs"
              />
              <Input
                name="allowedCidrs"
                placeholder="Enroll only from (optional CIDR)"
                title="Addresses or CIDR ranges, comma-separated, the agent may enroll from. Only enrollment is restricted; the device can connect from anywhere afterwards. Needs TRUSTED_PROXIES on the server."
                spellCheck={false}
                className="max-w-xs font-mono"
              />
              <AddButton />
            </form>

            {state.error && (
              <p role="alert" className="text-sm text-destructive">
                {state.error}
              </p>
            )}

            {state.ok && state.token && state.deviceId && (
              <EnrollmentInstructions
                token={state.token}
                deviceId={state.deviceId}
                serverUrl={serverUrl}
                serverPins={serverPins}
              />
            )}
          </CardContent>
        </Card>
        )}

        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              Devices ({devices.length})
            </CardTitle>
          </CardHeader>
          <CardContent>
            <DeviceList
              devices={devices}
              canRevoke={canRevoke}
              canDelete={canDelete}
            />
          </CardContent>
        </Card>
    </div>
  );
}
