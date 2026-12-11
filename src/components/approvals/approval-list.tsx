"use client";

import { useEffect, useRef, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  approveRequestAction,
  cancelRequestAction,
  rejectRequestAction,
  type ApprovalActionState,
} from "@/app/_actions/approvals";
import { useEventStream } from "@/components/realtime/event-stream";

export interface ApprovalRow {
  id: string;
  command: string;
  requester: string;
  isOwn: boolean;
  /** Device names resolved at request time. */
  targets: string[];
  groupName: string | null;
  broadcast: boolean;
  reasons: string[];
  reason: string | null;
  viaApi: boolean;
  status: string;
  createdAt: string;
  expiresAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionNote: string | null;
  error: string | null;
}

const STATUS_BADGE: Record<
  string,
  { label: string; variant: "secondary" | "outline" | "destructive" }
> = {
  PENDING: { label: "pending", variant: "secondary" },
  APPROVED: { label: "approved", variant: "secondary" },
  REJECTED: { label: "rejected", variant: "destructive" },
  EXPIRED: { label: "expired", variant: "outline" },
  CANCELLED: { label: "cancelled", variant: "outline" },
  FAILED: { label: "approved, not run", variant: "destructive" },
};

function when(iso: string) {
  return (
    <time dateTime={iso} suppressHydrationWarning>
      {new Date(iso).toLocaleString()}
    </time>
  );
}

function Targets({ row }: { row: ApprovalRow }) {
  const shown = row.targets.slice(0, 6).join(", ");
  const more = row.targets.length > 6 ? ` and ${row.targets.length - 6} more` : "";
  const group = row.groupName
    ? `${row.broadcast ? "broadcast to" : "group"} ${row.groupName}: `
    : "";
  return (
    <span>
      {group}
      {row.targets.length} device{row.targets.length === 1 ? "" : "s"}
      {row.targets.length > 0 && ` (${shown}${more})`}
    </span>
  );
}

function PendingCard({
  row,
  canApprove,
}: {
  row: ApprovalRow;
  canApprove: boolean;
}) {
  const [note, setNote] = useState("");
  const [result, setResult] = useState<ApprovalActionState | null>(null);
  const [pending, startTransition] = useTransition();

  const run = (fn: () => Promise<ApprovalActionState>) =>
    startTransition(async () => setResult(await fn()));

  return (
    <div className="space-y-3 rounded-lg border p-4">
      <pre className="overflow-x-auto rounded-md bg-zinc-950 px-3 py-2 font-mono text-[13px] whitespace-pre-wrap break-all text-zinc-100">
        {row.command}
      </pre>
      <div className="space-y-1 text-sm">
        <p>
          <span className="text-muted-foreground">Requested by</span>{" "}
          <span className="font-medium">{row.isOwn ? "you" : row.requester}</span>
          {row.viaApi && <span className="text-muted-foreground"> via API token</span>}
          <span className="text-muted-foreground"> · {when(row.createdAt)}</span>
        </p>
        <p>
          <span className="text-muted-foreground">Targets</span> <Targets row={row} />
        </p>
        {row.reason && (
          <p>
            <span className="text-muted-foreground">Justification</span> {row.reason}
          </p>
        )}
        <ul className="list-inside list-disc text-xs text-muted-foreground">
          {row.reasons.map((r) => (
            <li key={r}>Held: {r}</li>
          ))}
        </ul>
        <p className="text-xs text-muted-foreground">Expires {when(row.expiresAt)}</p>
      </div>

      {row.isOwn ? (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm text-muted-foreground">
            Waiting for another member to approve.
          </span>
          <Button
            size="sm"
            variant="outline"
            disabled={pending}
            onClick={() => run(() => cancelRequestAction(row.id))}
          >
            Cancel request
          </Button>
        </div>
      ) : canApprove ? (
        <div className="flex flex-wrap items-center gap-2">
          <Input
            value={note}
            onChange={(e) => setNote(e.target.value)}
            maxLength={500}
            placeholder="Note (optional)"
            aria-label="Decision note"
            className="max-w-xs"
          />
          <Button
            size="sm"
            disabled={pending}
            onClick={() => run(() => approveRequestAction(row.id, note))}
          >
            Approve and run
          </Button>
          <Button
            size="sm"
            variant="destructive"
            disabled={pending}
            onClick={() => run(() => rejectRequestAction(row.id, note))}
          >
            Reject
          </Button>
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">
          Your role cannot approve commands.
        </p>
      )}

      {result?.error && (
        <p role="alert" className="text-sm text-destructive">
          {result.error}
        </p>
      )}
      {result?.ok && result.dispatched !== undefined && (
        <p className="text-sm text-emerald-600">
          Approved and dispatched to {result.dispatched} device
          {result.dispatched === 1 ? "" : "s"}.
        </p>
      )}
    </div>
  );
}

export function ApprovalList({
  rows,
  canApprove,
}: {
  rows: ApprovalRow[];
  canApprove: boolean;
}) {
  const router = useRouter();
  const { approvals } = useEventStream();

  // Re-fetch when any request is created or decided, here or elsewhere.
  const signature = Object.entries(approvals)
    .map(([id, a]) => `${id}:${a.status}`)
    .join(",");
  const seen = useRef(signature);
  useEffect(() => {
    if (seen.current === signature) return;
    seen.current = signature;
    router.refresh();
  }, [signature, router]);

  const pending = rows.filter((r) => r.status === "PENDING");
  const decided = rows.filter((r) => r.status !== "PENDING");

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Waiting for approval ({pending.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {pending.length === 0 && (
            <p className="text-sm text-muted-foreground">
              Nothing is waiting. Commands held by the approval policy appear
              here; set the policy under Team settings.
            </p>
          )}
          {pending.map((row) => (
            <PendingCard key={row.id} row={row} canApprove={canApprove} />
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Recent decisions</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {decided.length === 0 && (
            <p className="text-sm text-muted-foreground">No decisions yet.</p>
          )}
          {decided.map((row) => {
            const badge = STATUS_BADGE[row.status] ?? {
              label: row.status.toLowerCase(),
              variant: "outline" as const,
            };
            return (
              <div key={row.id} className="space-y-1 rounded-lg border p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={badge.variant}>{badge.label}</Badge>
                  <code className="min-w-0 flex-1 truncate font-mono text-xs">
                    {row.command}
                  </code>
                </div>
                <p className="text-xs text-muted-foreground">
                  {row.isOwn ? "You" : row.requester} requested {when(row.createdAt)}
                  {" · "}
                  <Targets row={row} />
                  {row.decidedBy && (
                    <>
                      {" · "}
                      {row.status === "CANCELLED" ? "cancelled" : "decided"} by{" "}
                      {row.decidedBy}
                      {row.decidedAt && <> at {when(row.decidedAt)}</>}
                    </>
                  )}
                </p>
                {row.decisionNote && (
                  <p className="text-xs">Note: {row.decisionNote}</p>
                )}
                {row.error && (
                  <p className="text-xs text-destructive">{row.error}</p>
                )}
              </div>
            );
          })}
        </CardContent>
      </Card>
    </div>
  );
}
