"use client";

import { useState, useTransition } from "react";
import { Button } from "@/components/ui/button";
import { updateAgentAction } from "@/app/_actions/devices";
import {
  ApprovalHeldNotice,
  type HeldRequest,
} from "@/components/approvals/approval-held-notice";

/** Offers the newer signed release; the agent restarts into it. */
export function AgentUpdateButton({
  deviceId,
  version,
  online,
}: {
  deviceId: string;
  version: string;
  online: boolean;
}) {
  const [pending, start] = useTransition();
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [held, setHeld] = useState<HeldRequest | null>(null);

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button
        size="sm"
        variant="outline"
        disabled={!online || pending || message?.ok || held !== null}
        onClick={() =>
          start(async () => {
            const res = await updateAgentAction(deviceId);
            if (res.ok && res.approval) {
              setHeld(res.approval);
              return;
            }
            setMessage(
              res.ok
                ? { ok: true, text: `Updating to ${res.version}. The agent restarts when it is done.` }
                : { ok: false, text: res.error ?? "Update failed" },
            );
          })
        }
      >
        {pending ? "Sending…" : `Update agent to ${version}`}
      </Button>
      {message && (
        <span
          role={message.ok ? "status" : "alert"}
          className={`text-xs ${message.ok ? "text-muted-foreground" : "text-destructive"}`}
        >
          {message.text}
        </span>
      )}
      {held && (
        <ApprovalHeldNotice held={held} what={`Updating the agent to ${version}`} />
      )}
    </div>
  );
}
