"use client";

import { useActionState, useState, useTransition } from "react";
import { useFormStatus } from "react-dom";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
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
  rotateAllCredentialsAction,
  updateCredentialRotationIntervalAction,
  type RotationIntervalState,
} from "@/app/_actions/credentials";

function SaveButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : "Save interval"}
    </Button>
  );
}

export function CredentialRotationSettings({
  days,
  summary,
  canManage,
  canRotate,
}: {
  /** Current interval; null when automatic rotation is off. */
  days: number | null;
  summary: { rotatable: number; inFlight: number; failed: number; never: number };
  canManage: boolean;
  canRotate: boolean;
}) {
  const router = useRouter();
  const [state, formAction] = useActionState<RotationIntervalState, FormData>(
    updateCredentialRotationIntervalAction,
    {},
  );
  const [enabled, setEnabled] = useState(days !== null);
  const [value, setValue] = useState(String(days ?? 90));
  const [pending, start] = useTransition();
  const [result, setResult] = useState<string | null>(null);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Device credentials</CardTitle>
      </CardHeader>
      <CardContent className="space-y-6">
        <p className="text-sm text-muted-foreground">
          Every device has its own broker password. Rotating it sends a new
          one to the agent, which saves it before the broker switches over, so
          a device that misses a step keeps its old password. Agents too old to
          support rotation are left unchanged and reported as failed.
        </p>
        <p className="text-sm">
          {summary.rotatable} enrolled device{summary.rotatable === 1 ? "" : "s"}
          {summary.never > 0 && <>, {summary.never} never rotated</>}
          {summary.inFlight > 0 && <>, {summary.inFlight} rotating now</>}
          {summary.failed > 0 && (
            <span className="text-destructive">, {summary.failed} failed last time</span>
          )}
          .
        </p>

        <form action={formAction} className="space-y-3">
          <label className="flex items-center gap-2 text-sm font-medium">
            <Checkbox
              name="enabled"
              value="on"
              checked={enabled}
              onCheckedChange={(v) => setEnabled(v === true)}
              disabled={!canManage}
            />
            Rotate automatically
          </label>
          <div className="flex items-center gap-2 text-sm">
            <label htmlFor="rotation-days">Every</label>
            <Input
              id="rotation-days"
              name="days"
              type="number"
              min={1}
              max={365}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              disabled={!enabled || !canManage}
              className="w-24"
            />
            <span>days</span>
          </div>
          <p className="text-xs text-muted-foreground">
            Counted from each device&apos;s last rotation, or its enrollment.
            Offline devices rotate when they next connect; a failed automatic
            rotation is retried after a day.
          </p>
          {canManage ? (
            <SaveButton />
          ) : (
            <p className="text-xs text-muted-foreground">
              Your role cannot change team settings.
            </p>
          )}
          {state.error && (
            <p role="alert" className="text-sm text-destructive">
              {state.error}
            </p>
          )}
          {state.ok && <p className="text-sm text-emerald-600">Saved.</p>}
        </form>

        {canRotate && (
          <div className="flex flex-wrap items-center gap-2">
            <AlertDialog>
              <AlertDialogTrigger
                render={
                  <Button variant="outline" disabled={pending || summary.rotatable === 0}>
                    {pending ? "Requesting…" : "Rotate all devices now"}
                  </Button>
                }
              />
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>Rotate every device&apos;s credential?</AlertDialogTitle>
                  <AlertDialogDescription>
                    Each online device gets a new broker password and
                    reconnects once, a few at a time. Offline devices rotate
                    when they next connect. Devices already rotating are
                    skipped.
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>Cancel</AlertDialogCancel>
                  <AlertDialogAction
                    onClick={() =>
                      start(async () => {
                        const res = await rotateAllCredentialsAction();
                        setResult(
                          res.ok
                            ? `Rotation requested for ${res.requested} device${res.requested === 1 ? "" : "s"}.`
                            : (res.error ?? "Request failed"),
                        );
                        router.refresh();
                      })
                    }
                  >
                    Rotate all
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
            {result && (
              <span role="status" className="text-sm text-muted-foreground">
                {result}
              </span>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
