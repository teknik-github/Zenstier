"use client";

import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  updateDeviceIpPolicyAction,
  type DeviceIpPolicyState,
} from "@/app/_actions/device-network";

const TEXTAREA =
  "w-full max-w-xl rounded-lg border border-input bg-transparent px-2.5 py-1.5 font-mono text-sm outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 read-only:opacity-70 disabled:opacity-60 dark:bg-input/30";

export interface IpHistoryEntry {
  ip: string;
  firstSeenAt: string;
  lastConnectedAt: string | null;
  connectCount: number;
  lastBlockedAt: string | null;
  blockedCount: number;
  allowed: boolean;
}

function SaveButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : "Save address restriction"}
    </Button>
  );
}

/**
 * Where the device connects from (as the broker saw it) and which addresses
 * its credential works from. Times arrive preformatted by the server page.
 */
export function DeviceNetworkAccess({
  deviceId,
  deviceName,
  observedIp,
  observedAt,
  history,
  inherit,
  allowlist,
  teamDefault,
  canManage,
  canVerifyHttp,
  brokerProblem,
}: {
  deviceId: string;
  deviceName: string;
  observedIp: string | null;
  observedAt: string | null;
  history: IpHistoryEntry[];
  inherit: boolean;
  allowlist: string[];
  teamDefault: string[];
  canManage: boolean;
  /** False while TRUSTED_PROXIES is unset: a list then refuses every agent HTTP request. */
  canVerifyHttp: boolean;
  /** Set when the last push or sync to the broker plugin failed. */
  brokerProblem: string | null;
}) {
  const [state, formAction] = useActionState<DeviceIpPolicyState, FormData>(
    updateDeviceIpPolicyAction,
    {},
  );
  const [mode, setMode] = useState<"inherit" | "custom">(inherit ? "inherit" : "custom");
  // Controlled, so a refused save keeps what was typed.
  const [text, setText] = useState(allowlist.join("\n"));
  const effective = mode === "inherit" ? teamDefault : null;

  return (
    <div className="space-y-6">
      <section className="space-y-2">
        <h3 className="text-sm font-medium">Where it connects from</h3>
        <p className="text-sm">
          Last broker connection:{" "}
          {observedIp ? (
            <>
              <code className="rounded bg-muted px-1.5 py-0.5">{observedIp}</code>
              {observedAt && <span className="text-muted-foreground"> at {observedAt}</span>}
            </>
          ) : (
            <span className="text-muted-foreground">
              not seen yet. Addresses are recorded from the next connection.
            </span>
          )}
        </p>
        <p className="text-xs text-muted-foreground">
          This is the address the broker saw on the TCP connection, not one the
          agent reports. Behind NAT it is the NAT&apos;s public address.
        </p>
        {history.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Address</TableHead>
                <TableHead>Last connected</TableHead>
                <TableHead className="text-right">Connections</TableHead>
                <TableHead>Last refused</TableHead>
                <TableHead className="text-right">Refusals</TableHead>
                <TableHead>First seen</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {history.map((h) => (
                <TableRow key={h.ip}>
                  <TableCell className="font-mono text-xs">
                    {h.ip}
                    {!h.allowed && (
                      <Badge variant="outline" className="ml-2">
                        not allowed
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell className="text-xs">{h.lastConnectedAt ?? "never"}</TableCell>
                  <TableCell className="text-right text-xs tabular-nums">{h.connectCount}</TableCell>
                  <TableCell className="text-xs">{h.lastBlockedAt ?? "—"}</TableCell>
                  <TableCell
                    className={`text-right text-xs tabular-nums ${h.blockedCount ? "text-destructive" : ""}`}
                  >
                    {h.blockedCount}
                  </TableCell>
                  <TableCell className="text-xs">{h.firstSeenAt}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </section>

      <form action={formAction} className="space-y-4">
        <input type="hidden" name="deviceId" value={deviceId} />
        <div className="space-y-1">
          <h3 className="text-sm font-medium">Allowed source addresses</h3>
          <p className="text-sm text-muted-foreground">
            The device&apos;s broker credential only works from these
            addresses: the broker refuses the connection from anywhere else
            before the password is checked, and drops a live session the moment
            its address is removed. File transfers are checked the same way.
          </p>
        </div>

        {brokerProblem && (
          <p className="text-sm text-amber-600 dark:text-amber-400">
            The broker is not applying address restrictions right now:{" "}
            {brokerProblem}
          </p>
        )}
        {!canVerifyHttp && (
          <p className="text-sm text-amber-600 dark:text-amber-400">
            TRUSTED_PROXIES is not set, so the server cannot verify the address
            of agent HTTP requests. With a list in force, file transfers to and
            from this device are refused. Broker connections are unaffected.
          </p>
        )}

        <fieldset className="space-y-2" disabled={!canManage}>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name="mode"
              value="inherit"
              checked={mode === "inherit"}
              onChange={() => setMode("inherit")}
              className="mt-1"
            />
            <span>
              Follow the team default
              <span className="block text-xs text-muted-foreground">
                {teamDefault.length
                  ? `Currently: ${teamDefault.join(", ")}`
                  : "Currently any address (set it under Team → Settings)."}
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name="mode"
              value="custom"
              checked={mode === "custom"}
              onChange={() => setMode("custom")}
              className="mt-1"
            />
            <span>
              Use this device&apos;s own list
              <span className="block text-xs text-muted-foreground">
                Empty means any address, whatever the team default says.
              </span>
            </span>
          </label>
        </fieldset>

        <div className="space-y-1.5">
          <label htmlFor={`ip-allow-${deviceId}`} className="sr-only">
            Allowed addresses for {deviceName}
          </label>
          <textarea
            id={`ip-allow-${deviceId}`}
            name="allowlist"
            value={effective ? effective.join("\n") : text}
            onChange={(e) => setText(e.target.value)}
            placeholder={"203.0.113.10\n198.51.100.0/24   # site NAT\n2001:db8:42::/48"}
            readOnly={!canManage || mode === "inherit"}
            rows={5}
            spellCheck={false}
            className={TEXTAREA}
          />
          <p className="text-xs text-muted-foreground">
            IPv4 or IPv6 addresses and CIDR ranges, one per line or separated
            by commas; <code>#</code> starts a comment.
          </p>
        </div>

        {state.needsConfirmation && (
          <label className="flex items-start gap-2 text-sm text-destructive">
            <Checkbox name="confirmLockout" value="on" className="mt-0.5" />
            I understand this can disconnect {deviceName} until the list is
            corrected.
          </label>
        )}

        {canManage ? (
          <SaveButton />
        ) : (
          <p className="text-xs text-muted-foreground">
            Your role cannot change device address restrictions.
          </p>
        )}
        {state.error && (
          <p role="alert" className="text-sm text-destructive">
            {state.error}
          </p>
        )}
        {state.ok && (
          <p className="text-sm text-emerald-600">
            Saved.
            {state.kicked ? ` The broker disconnected ${state.kicked} session${state.kicked === 1 ? "" : "s"} from an address no longer allowed.` : ""}
          </p>
        )}
        {state.brokerWarning && (
          <p role="alert" className="text-sm text-amber-600 dark:text-amber-400">
            Saved, but the broker has not applied it yet ({state.brokerWarning}).
            The worker retries within a few minutes.
          </p>
        )}
      </form>
    </div>
  );
}
