"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { useEventStream } from "@/components/realtime/event-stream";

/** What a held action returns: see HeldForApproval in the approvals module. */
export interface HeldRequest {
  requestId: string;
  expiresAt: string;
  reasons: string[];
}

export function approvalHref(requestId: string) {
  return `/dashboard/approvals#request-${requestId}`;
}

function time(iso: string) {
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/**
 * Tells the requester that an action is waiting for a second member, and
 * follows the decision live. `approved` replaces the default text once the
 * request is approved, e.g. with an "open now" button for a terminal.
 */
export function ApprovalHeldNotice({
  held,
  what,
  approved,
}: {
  held: HeldRequest;
  /** "Opening a terminal", "Sending this file", … */
  what: string;
  approved?: ReactNode;
}) {
  const { approvals } = useEventStream();
  const update = approvals[held.requestId];
  const status = update?.status ?? "PENDING";
  const link = (
    <Link href={approvalHref(held.requestId)} className="underline underline-offset-2">
      View the request
    </Link>
  );

  if (status === "PENDING") {
    return (
      <div role="status" className="space-y-1 text-sm">
        <p className="font-medium text-amber-600 dark:text-amber-400">
          Waiting for approval: nothing has happened yet.
        </p>
        <p className="text-muted-foreground">
          {what} needs another member to approve it under Approvals before{" "}
          {time(held.expiresAt)}. {link}
        </p>
        {held.reasons.map((r) => (
          <p key={r} className="text-xs text-muted-foreground">
            Reason: {r}
          </p>
        ))}
      </div>
    );
  }
  if (status === "APPROVED") {
    return (
      <div role="status" className="space-y-1 text-sm">
        {approved ?? <p className="text-emerald-600">Approved. {what} is under way.</p>}
      </div>
    );
  }
  const text: Record<string, string> = {
    REJECTED: "Rejected: nothing was done.",
    EXPIRED: "Expired without a decision: nothing was done.",
    CANCELLED: "Cancelled: nothing was done.",
    FAILED: `Approved, but it could not be carried out${update?.error ? `: ${update.error}` : "."}`,
  };
  return (
    <p role="alert" className="text-sm text-destructive">
      {text[status] ?? status.toLowerCase()} {link}
    </p>
  );
}
