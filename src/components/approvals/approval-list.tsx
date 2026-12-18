"use client";

import { useEffect, useRef, useState, useTransition } from "react";
import Link from "next/link";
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
import { useStepUp } from "@/components/security/step-up";

export type ApprovalKindView =
  | "COMMAND"
  | "TERMINAL"
  | "FILE_PUSH"
  | "FILE_PULL"
  | "AGENT_UPDATE"
  | "POLICY_CHANGE"
  | "SCHEDULE";

export interface ApprovalRow {
  id: string;
  kind: ApprovalKindView;
  /** The command, or a stored one-line summary for other kinds. */
  command: string;
  /** "Open terminal on web-01"; the command itself for COMMAND. */
  title: string;
  details: string[];
  /** Public device id for the single-device kinds. */
  deviceId: string | null;
  /** Own approved terminal request with its grant unspent: open by then. */
  grantUntil: string | null;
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

const APPROVE_LABEL: Record<ApprovalKindView, string> = {
  COMMAND: "Approve and run",
  TERMINAL: "Grant terminal access",
  FILE_PUSH: "Approve and send",
  FILE_PULL: "Approve and fetch",
  AGENT_UPDATE: "Approve and update",
  POLICY_CHANGE: "Approve policy change",
  SCHEDULE: "Approve schedule",
};

function GrantLink({ row }: { row: ApprovalRow }) {
  if (!row.grantUntil || !row.deviceId) return null;
  return (
    <p className="text-sm text-emerald-600">
      Access approved until{" "}
      {new Date(row.grantUntil).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.{" "}
      <Link
        href={`/dashboard/devices/${encodeURIComponent(row.deviceId)}?tab=terminal`}
        className="font-medium underline underline-offset-2"
      >
        Open the terminal now
      </Link>
    </p>
  );
}

function What({ row }: { row: ApprovalRow }) {
  if (row.kind === "COMMAND") {
    return (
      <pre className="overflow-x-auto rounded-md bg-zinc-950 px-3 py-2 font-mono text-[13px] whitespace-pre-wrap break-all text-zinc-100">
        {row.command}
      </pre>
    );
  }
  return (
    <div className="space-y-1">
      <p className="font-medium break-all">{row.title}</p>
      {row.details.length > 0 && (
        <ul className="list-inside list-disc text-xs break-all text-muted-foreground">
          {row.details.map((d) => (
            <li key={d}>{d}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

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
  canApprovePolicy,
}: {
  row: ApprovalRow;
  canApprove: boolean;
  canApprovePolicy: boolean;
}) {
  const canDecide = row.kind === "POLICY_CHANGE" ? canApprovePolicy : canApprove;
  const [note, setNote] = useState("");
  const [result, setResult] = useState<ApprovalActionState | null>(null);
  const [pending, startTransition] = useTransition();
  const withStepUp = useStepUp();

  // Deciding needs a fresh authenticator code (step-up) for accounts with 2FA.
  const run = (fn: () => Promise<ApprovalActionState>) =>
    startTransition(async () => setResult(await withStepUp(fn)));

  return (
    <div id={`request-${row.id}`} className="scroll-mt-20 space-y-3 rounded-lg border p-4">
      <What row={row} />
      <div className="space-y-1 text-sm">
        <p>
          <span className="text-muted-foreground">Requested by</span>{" "}
          <span className="font-medium">{row.isOwn ? "you" : row.requester}</span>
          {row.viaApi && <span className="text-muted-foreground"> via API token</span>}
          <span className="text-muted-foreground"> · {when(row.createdAt)}</span>
        </p>
        {row.kind === "COMMAND" && (
          <p>
            <span className="text-muted-foreground">Targets</span> <Targets row={row} />
          </p>
        )}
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
      ) : canDecide ? (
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
            {APPROVE_LABEL[row.kind]}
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
          {row.kind === "POLICY_CHANGE"
            ? "Deciding a policy change needs both Approve commands and Manage team settings."
            : "Your role cannot approve requests."}
        </p>
      )}

      {result?.error && (
        <p role="alert" className="text-sm text-destructive">
          {result.error}
        </p>
      )}
      {result?.ok && result.message && (
        <p className="text-sm text-emerald-600">{result.message}</p>
      )}
    </div>
  );
}

export function ApprovalList({
  rows,
  canApprove,
  canApprovePolicy,
}: {
  rows: ApprovalRow[];
  canApprove: boolean;
  /** Holds both command:approve and team:manage_settings. */
  canApprovePolicy: boolean;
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
              Nothing is waiting. Commands, terminals, file transfers and
              policy changes held by the approval policy appear here; set the
              policy under Team settings.
            </p>
          )}
          {pending.map((row) => (
            <PendingCard
              key={row.id}
              row={row}
              canApprove={canApprove}
              canApprovePolicy={canApprovePolicy}
            />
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
              <div
                key={row.id}
                id={`request-${row.id}`}
                className="scroll-mt-20 space-y-1 rounded-lg border p-3 text-sm"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={badge.variant}>{badge.label}</Badge>
                  {row.kind === "COMMAND" ? (
                    <code className="min-w-0 flex-1 truncate font-mono text-xs">
                      {row.command}
                    </code>
                  ) : (
                    <span className="min-w-0 flex-1 truncate">{row.title}</span>
                  )}
                </div>
                <p className="text-xs text-muted-foreground">
                  {row.isOwn ? "You" : row.requester} requested {when(row.createdAt)}
                  {row.kind === "COMMAND" && (
                    <>
                      {" · "}
                      <Targets row={row} />
                    </>
                  )}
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
                <GrantLink row={row} />
              </div>
            );
          })}
        </CardContent>
      </Card>
    </div>
  );
}
