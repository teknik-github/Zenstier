"use client";

import { useState, useTransition } from "react";
import { Button } from "@/components/ui/button";
import { updateAgentAction } from "@/app/_actions/devices";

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

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button
        size="sm"
        variant="outline"
        disabled={!online || pending || message?.ok}
        onClick={() =>
          start(async () => {
            const res = await updateAgentAction(deviceId);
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
    </div>
  );
}
