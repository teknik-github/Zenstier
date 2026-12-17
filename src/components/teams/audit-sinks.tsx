"use client";

import { useActionState, useState, useTransition } from "react";
import { useFormStatus } from "react-dom";
import { Badge } from "@/components/ui/badge";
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
  createAuditSinkAction,
  deleteAuditSinkAction,
  rotateAuditSinkSecretAction,
  setAuditSinkEnabledAction,
  testAuditSinkAction,
  type AuditSinkActionState,
} from "@/app/_actions/audit";

export interface AuditSinkRow {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  cursorAt: string;
  deliveredCount: number;
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  lastError: string | null;
  consecutiveFailures: number;
  nextAttemptAt: string | null;
}

/** Same rendering as the history page, so the two can be compared. */
function stamp(iso: string) {
  return `${iso.replace("T", " ").slice(0, 19)} UTC`;
}

function CreateButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Adding…" : "Add stream"}
    </Button>
  );
}

function SecretOnce({ secret, onDismiss }: { secret: string; onDismiss: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-4">
      <p className="text-sm font-medium">
        Copy this signing secret now. It is shown only once.
      </p>
      <div className="flex gap-2">
        <code className="flex-1 overflow-x-auto rounded bg-muted px-2 py-1.5 text-xs">
          {secret}
        </code>
        <Button
          size="sm"
          variant="outline"
          onClick={async () => {
            await navigator.clipboard.writeText(secret);
            setCopied(true);
          }}
        >
          {copied ? "Copied" : "Copy"}
        </Button>
        <Button size="sm" variant="ghost" onClick={onDismiss}>
          Done
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        Your receiver uses it to verify the <code>X-Zenstier-Signature</code>{" "}
        header. See INSTALL.md, &ldquo;Audit log streaming&rdquo;.
      </p>
    </div>
  );
}

function state(sink: AuditSinkRow) {
  if (!sink.enabled) return <Badge variant="outline">paused</Badge>;
  if (sink.consecutiveFailures > 0) return <Badge variant="destructive">failing</Badge>;
  if (!sink.lastSuccessAt) return <Badge variant="secondary">waiting</Badge>;
  return <Badge variant="secondary">delivering</Badge>;
}

function Confirm({
  trigger,
  title,
  description,
  confirmLabel,
  destructive,
  disabled,
  onConfirm,
}: {
  trigger: string;
  title: string;
  description: string;
  confirmLabel: string;
  destructive?: boolean;
  disabled?: boolean;
  onConfirm: () => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <AlertDialog open={open} onOpenChange={setOpen}>
      <AlertDialogTrigger
        render={
          <Button size="sm" variant={destructive ? "destructive" : "outline"} disabled={disabled}>
            {trigger}
          </Button>
        }
      />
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

export function AuditSinks({ sinks }: { sinks: AuditSinkRow[] }) {
  const [createState, createFormAction] = useActionState<AuditSinkActionState, FormData>(
    createAuditSinkAction,
    {},
  );
  const [pending, startTransition] = useTransition();
  const [message, setMessage] = useState<{ sinkId: string; text: string; error?: boolean } | null>(
    null,
  );
  // Secret from the latest create or rotate; cleared once acknowledged.
  const [shownSecret, setShownSecret] = useState<string | null>(null);
  const [dismissedCreate, setDismissedCreate] = useState<string | null>(null);
  const createSecret =
    createState.secret && createState.secret !== dismissedCreate ? createState.secret : null;

  const run = (sinkId: string, fn: () => Promise<AuditSinkActionState>) =>
    startTransition(async () => {
      setMessage(null);
      const r = await fn();
      if (r.secret) setShownSecret(r.secret);
      if (r.error) setMessage({ sinkId, text: r.error, error: true });
      else if (r.report) {
        setMessage({ sinkId, text: `Test event ${r.report}`, error: r.report !== "delivered" });
      }
    });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Audit log streaming</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          Send every audit event to a SIEM or log collector as signed JSON
          batches over HTTPS. Events leave about 30 seconds after they are
          recorded. Delivery is at-least-once: a batch may repeat after a
          failure or restart, so deduplicate on the event <code>id</code>. A
          failing endpoint is retried with backoff up to once an hour, and
          nothing is skipped while it is down.
        </p>

        {(shownSecret ?? createSecret) && (
          <SecretOnce
            secret={(shownSecret ?? createSecret)!}
            onDismiss={() => {
              setShownSecret(null);
              setDismissedCreate(createState.secret ?? null);
            }}
          />
        )}

        {sinks.length === 0 && (
          <p className="text-sm text-muted-foreground">No streams configured.</p>
        )}

        {sinks.map((s) => (
          <div key={s.id} className="space-y-2 rounded-lg border p-3">
            <div className="flex flex-wrap items-start gap-3">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center gap-2">
                  <p className="font-medium">{s.name}</p>
                  {state(s)}
                </div>
                <p className="truncate text-xs text-muted-foreground">
                  <code>{s.url}</code>
                </p>
                <p className="text-xs text-muted-foreground">
                  {s.deliveredCount} event{s.deliveredCount === 1 ? "" : "s"} delivered
                  {s.lastSuccessAt
                    ? ` · last delivery ${stamp(s.lastSuccessAt)}`
                    : " · nothing delivered yet"}
                  {s.lastSuccessAt && ` · sent up to ${stamp(s.cursorAt)}`}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={pending}
                  onClick={() => run(s.id, () => testAuditSinkAction(s.id))}
                >
                  Send test event
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={pending}
                  onClick={() => run(s.id, () => setAuditSinkEnabledAction(s.id, !s.enabled))}
                >
                  {s.enabled ? "Pause" : "Resume"}
                </Button>
                <Confirm
                  trigger="Rotate secret"
                  title={`Rotate the secret for ${s.name}?`}
                  description="A new secret is issued and the current one stops working immediately. Deliveries fail verification until the receiver has the new one."
                  confirmLabel="Rotate secret"
                  disabled={pending}
                  onConfirm={() => run(s.id, () => rotateAuditSinkSecretAction(s.id))}
                />
                <Confirm
                  trigger="Delete"
                  title={`Delete ${s.name}?`}
                  description="Streaming to this endpoint stops and its delivery position is lost. Events already delivered stay where they are."
                  confirmLabel="Delete stream"
                  destructive
                  disabled={pending}
                  onConfirm={() => run(s.id, () => deleteAuditSinkAction(s.id))}
                />
              </div>
            </div>

            {s.enabled && s.consecutiveFailures > 0 && s.lastError && (
              <div
                role="status"
                className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-xs"
              >
                <p className="font-medium text-destructive">
                  {s.consecutiveFailures} failed attempt
                  {s.consecutiveFailures === 1 ? "" : "s"} in a row: {s.lastError}
                </p>
                <p className="text-muted-foreground">
                  {s.lastAttemptAt && `Last tried ${stamp(s.lastAttemptAt)}. `}
                  {s.nextAttemptAt && `Next retry ${stamp(s.nextAttemptAt)}. `}
                  Undelivered events are kept and sent once the endpoint
                  accepts them. A successful test event retries straight away.
                </p>
              </div>
            )}
            {!s.enabled && s.lastError && (
              <p className="text-xs text-muted-foreground">
                Last error before pausing: {s.lastError}
              </p>
            )}

            {message?.sinkId === s.id && (
              <p
                role={message.error ? "alert" : "status"}
                className={`text-sm ${message.error ? "text-destructive" : "text-emerald-600"}`}
              >
                {message.text}
              </p>
            )}
          </div>
        ))}

        <form action={createFormAction} className="space-y-3 rounded-lg border border-dashed p-3">
          <p className="text-sm font-medium">Add a stream</p>
          <div className="flex flex-wrap gap-2">
            <Input
              name="name"
              placeholder="Name (e.g. Splunk)"
              required
              maxLength={80}
              className="sm:max-w-48"
            />
            <Input
              name="url"
              type="url"
              placeholder="https://collector.example.com/zenstier"
              required
              maxLength={500}
              className="min-w-60 max-w-md flex-1"
            />
          </div>
          <label className="flex items-center gap-2 text-sm">
            <Checkbox name="includeHistory" value="on" />
            Also send the existing audit history, not only new events
          </label>
          <CreateButton />
          {createState.error && (
            <p role="alert" className="text-sm text-destructive">
              {createState.error}
            </p>
          )}
        </form>
      </CardContent>
    </Card>
  );
}
