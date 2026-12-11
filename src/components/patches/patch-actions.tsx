"use client";

import { useState, useTransition } from "react";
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
import { patchDevicesAction, type PatchRunResult } from "@/app/_actions/patches";

type Scope = "security" | "all";

const COPY: Record<Scope, { button: string; title: string; description: string }> = {
  security: {
    button: "Install security updates",
    title: "Install security updates",
    description:
      "Refreshes the package lists and installs packages from the security repositories (apt -security pocket, dnf/yum --security, zypper security patches). Alpine has no security channel and is skipped.",
  },
  all: {
    button: "Install all updates",
    title: "Install all updates",
    description:
      "Refreshes the package lists and upgrades every package with a newer version. Services may restart while packages are replaced.",
  },
};

/**
 * Patch buttons for one or many devices. The command itself is built on the
 * server from each device's package manager; this only picks the scope.
 */
export function PatchActions({
  deviceIds,
  targetLabel,
  names = {},
  disabled = false,
  onDispatched,
}: {
  deviceIds: string[];
  /** "web-01" or "3 devices", for the confirmation. */
  targetLabel: string;
  /** Public id to display name, for skip reasons. */
  names?: Record<string, string>;
  disabled?: boolean;
  onDispatched?: (result: PatchRunResult) => void;
}) {
  const [pending, start] = useTransition();
  const [result, setResult] = useState<PatchRunResult | null>(null);

  const run = (scope: Scope) =>
    start(async () => {
      const res = await patchDevicesAction(scope, { deviceIds });
      setResult(res);
      if (res.ok) onDispatched?.(res);
    });

  const off = disabled || pending || deviceIds.length === 0;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        {(["security", "all"] as const).map((scope) => (
          <AlertDialog key={scope}>
            <AlertDialogTrigger
              disabled={off}
              render={
                <Button size="sm" variant={scope === "security" ? "default" : "outline"} disabled={off}>
                  {pending ? "Sending…" : COPY[scope].button}
                </Button>
              }
            />
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>
                  {COPY[scope].title} on {targetLabel}?
                </AlertDialogTitle>
                <AlertDialogDescription>
                  {COPY[scope].description} Each device runs it as root with a
                  30 minute timeout. Nothing is rebooted.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>Cancel</AlertDialogCancel>
                <AlertDialogAction onClick={() => run(scope)}>
                  {COPY[scope].button}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        ))}
      </div>
      {result && <PatchResultSummary result={result} names={names} />}
    </div>
  );
}

function PatchResultSummary({
  result,
  names,
}: {
  result: PatchRunResult;
  names: Record<string, string>;
}) {
  if (!result.ok) {
    return (
      <p role="alert" className="text-sm text-destructive">
        {result.error ?? "Patch run failed"}
      </p>
    );
  }
  const n = result.dispatched.length;
  return (
    <div role="status" className="space-y-1 text-xs text-muted-foreground">
      <p>
        Sent to {n} device{n === 1 ? "" : "s"}. Output appears in the console
        history; the inventory refreshes when each run finishes.
      </p>
      {result.skipped.length > 0 && (
        <ul className="list-inside list-disc">
          {result.skipped.map((s) => (
            <li key={s.deviceId}>
              {names[s.deviceId] ?? s.deviceId}: {s.reason}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
