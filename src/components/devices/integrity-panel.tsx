"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import { acknowledgeIntegrityAction } from "@/app/_actions/integrity";

type PinState = "enforced" | "pending" | "missing" | "unpinned";

export interface IntegrityPanelData {
  state: "OK" | "SUSPECTED";
  reasons: string[];
  binaryVerdict: string;
  reportedAt: string;
  baselineAt: string;
  suspectedAt: string | null;
  acknowledgedAt: string | null;
  /** Rows of expected vs reported values. */
  rows: { label: string; expected: string; reported: string }[];
  pins: { broker: PinState; server: PinState; configured: boolean };
  commandKey: {
    state: "current" | "other" | "none" | "unknown";
    agentKeyId: string | null;
    serverKeyId: string | null;
  };
  allow: { exec: boolean; pty: boolean; file_transfer: boolean; update: boolean; logs: boolean } | null;
}

const KEY_LABEL: Record<IntegrityPanelData["commandKey"]["state"], string> = {
  current: "verifies signed commands",
  other: "holds another signing key (the current one is being sent)",
  none: "has no signing key yet and refuses every command",
  unknown: "predates command signing",
};

const ALLOW_LABEL: Record<keyof NonNullable<IntegrityPanelData["allow"]>, string> = {
  exec: "commands",
  pty: "terminal",
  file_transfer: "file transfer",
  update: "self-update",
  logs: "logs",
};

const VERDICT: Record<string, string> = {
  release: "signed release",
  unsigned: "no signed release known for this version",
  mismatch: "does not match the signed release",
  unknown: "could not be read",
};

const PIN_LABEL: Record<PinState, string> = {
  enforced: "enforced",
  pending: "delivered, waiting for a connection that presents a pinned key",
  missing: "not yet delivered",
  unpinned: "not pinned",
};

const short = (v: string) => (/^[0-9a-f]{64}$/.test(v) ? v.slice(0, 16) + "…" : v);

/**
 * The device's agent integrity: whether what it runs as matches its baseline,
 * why not, and (with device:manage_integrity) the button that accepts the
 * current state. Times arrive preformatted by the server page.
 */
export function IntegrityPanel({
  deviceId,
  data,
  canManage,
}: {
  deviceId: string;
  data: IntegrityPanelData | null;
  canManage: boolean;
}) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [open, setOpen] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  if (!data) {
    return (
      <div className="text-sm">
        <div className="text-xs text-muted-foreground">Agent integrity</div>
        <p>Not reported yet. Agents report it on connect from this version on.</p>
      </div>
    );
  }

  const suspected = data.state === "SUSPECTED";

  return (
    <div className="flex flex-col gap-2 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-muted-foreground">Agent integrity</span>
        <Badge variant={suspected ? "destructive" : "outline"}>
          {suspected ? "tamper suspected" : "matches baseline"}
        </Badge>
        <span className="text-xs text-muted-foreground">
          binary: {VERDICT[data.binaryVerdict] ?? data.binaryVerdict} · reported {data.reportedAt}
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-muted-foreground">Command signing</span>
        <Badge variant={data.commandKey.state === "current" ? "outline" : "secondary"}>
          {data.commandKey.agentKeyId ?? "no key"}
        </Badge>
        <span className="text-xs text-muted-foreground">
          agent {KEY_LABEL[data.commandKey.state]}
          {data.commandKey.serverKeyId ? "" : " · this server has no signing key configured"}
        </span>
      </div>

      {data.allow && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">Allowed on this host</span>
          {(Object.keys(ALLOW_LABEL) as (keyof typeof ALLOW_LABEL)[]).map((k) => (
            <Badge key={k} variant={data.allow![k] ? "outline" : "destructive"}>
              {ALLOW_LABEL[k]} {data.allow![k] ? "on" : "off"}
            </Badge>
          ))}
          {Object.values(data.allow).some((v) => !v) && (
            <span className="text-xs text-muted-foreground">
              set in the agent config on the host; the dashboard cannot change it
            </span>
          )}
        </div>
      )}

      {suspected && (
        <ul className="list-disc space-y-0.5 pl-5 text-destructive">
          {data.reasons.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      )}

      <details className="text-xs">
        <summary className="cursor-pointer text-muted-foreground">
          Hashes and baseline (set {data.baselineAt}
          {data.acknowledgedAt ? `, last accepted ${data.acknowledgedAt}` : ""})
        </summary>
        <table className="mt-2 w-full table-fixed border-collapse font-mono">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th className="w-1/4 py-1 font-normal">Item</th>
              <th className="py-1 font-normal">Baseline</th>
              <th className="py-1 font-normal">Reported</th>
            </tr>
          </thead>
          <tbody>
            {data.rows.map((row) => (
              <tr
                key={row.label}
                className={row.expected !== row.reported ? "text-destructive" : undefined}
              >
                <td className="truncate py-0.5 pr-2 font-sans">{row.label}</td>
                <td className="truncate py-0.5 pr-2" title={row.expected}>
                  {short(row.expected)}
                </td>
                <td className="truncate py-0.5" title={row.reported}>
                  {short(row.reported)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="mt-2 font-sans text-muted-foreground">
          TLS pins: broker {PIN_LABEL[data.pins.broker]}; dashboard {PIN_LABEL[data.pins.server]}
          {data.pins.configured ? "" : " (pinning is not configured on this server)"}.
        </p>
        <p className="mt-1 font-sans text-muted-foreground">
          Someone with root on this host can make the agent report anything. This
          catches drift and careless tampering, not a determined intruder.
        </p>
      </details>

      {canManage && (
        <div className="flex flex-wrap items-center gap-2">
          <AlertDialog open={open} onOpenChange={setOpen}>
            <AlertDialogTrigger
              disabled={pending}
              render={
                <Button size="sm" variant={suspected ? "default" : "outline"}>
                  {pending ? "Accepting…" : "Accept as new baseline"}
                </Button>
              }
            />
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>Accept the current agent state?</AlertDialogTitle>
                <AlertDialogDescription>
                  The binary, unit files, configuration and pins this device
                  reported last become what it is checked against from now on,
                  and the tamper suspicion is cleared. Only do this once you know
                  why they changed. The decision is audited.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>Cancel</AlertDialogCancel>
                <AlertDialogAction
                  onClick={() => {
                    setOpen(false);
                    start(async () => {
                      const res = await acknowledgeIntegrityAction(deviceId);
                      setMessage(res.ok ? null : (res.error ?? "Could not accept"));
                      router.refresh();
                    });
                  }}
                >
                  Accept
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
          {message && (
            <span role="alert" className="text-xs text-destructive">
              {message}
            </span>
          )}
        </div>
      )}
    </div>
  );
}
