"use client";

import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  updateTeamDeviceIpPolicyAction,
  type DeviceIpPolicyState,
} from "@/app/_actions/device-network";

const TEXTAREA =
  "w-full max-w-xl rounded-lg border border-input bg-transparent px-2.5 py-1.5 font-mono text-sm outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 read-only:opacity-70 dark:bg-input/30";

function SaveButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : "Save device default"}
    </Button>
  );
}

export function DeviceIpDefaultSettings({
  allowlist,
  inheriting,
  restricted,
  canManage,
  brokerProblem,
}: {
  allowlist: string[];
  /** Devices that follow this default. */
  inheriting: number;
  /** Devices whose effective list is non-empty. */
  restricted: number;
  canManage: boolean;
  brokerProblem: string | null;
}) {
  const [state, formAction] = useActionState<DeviceIpPolicyState, FormData>(
    updateTeamDeviceIpPolicyAction,
    {},
  );
  const [text, setText] = useState(allowlist.join("\n"));

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Device source addresses</CardTitle>
      </CardHeader>
      <CardContent>
        <form action={formAction} className="space-y-4">
          <p className="text-sm text-muted-foreground">
            The addresses devices may connect to the broker from, for every
            device that does not set its own list ({inheriting} of them now).
            A stolen device credential then only works from these networks.
            Empty means any address. {restricted} device
            {restricted === 1 ? " is" : "s are"} restricted at the moment.
          </p>
          {brokerProblem && (
            <p className="text-sm text-amber-600 dark:text-amber-400">
              The broker is not applying address restrictions right now:{" "}
              {brokerProblem}
            </p>
          )}
          <div className="space-y-1.5">
            <label htmlFor="device-ip-default" className="block text-sm font-medium">
              Default allowed addresses
            </label>
            <textarea
              id="device-ip-default"
              name="allowlist"
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder={"198.51.100.0/24   # datacentre\n2001:db8:42::/48"}
              readOnly={!canManage}
              rows={4}
              spellCheck={false}
              className={TEXTAREA}
            />
            <p className="text-xs text-muted-foreground">
              Use the addresses devices reach the broker from, which behind NAT
              is the NAT&apos;s public address. Each device page shows the address
              it last connected from. Saving a list that excludes a device&apos;s
              last address needs a confirmation.
            </p>
          </div>

          {state.needsConfirmation && (
            <label className="flex items-start gap-2 text-sm text-destructive">
              <Checkbox name="confirmLockout" value="on" className="mt-0.5" />
              I understand the listed devices will be disconnected until the
              list is corrected.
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
              {state.kicked ? ` The broker disconnected ${state.kicked} session${state.kicked === 1 ? "" : "s"}.` : ""}
            </p>
          )}
          {state.brokerWarning && (
            <p role="alert" className="text-sm text-amber-600 dark:text-amber-400">
              Saved, but the broker has not applied it yet ({state.brokerWarning}).
              The worker retries within a few minutes.
            </p>
          )}
        </form>
      </CardContent>
    </Card>
  );
}
