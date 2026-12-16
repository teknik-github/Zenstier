"use client";

import { useEffect, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { rotateDeviceCredentialAction } from "@/app/_actions/credentials";

export type RotationState = "REQUESTED" | "SENT" | "SWITCHED" | "COMPLETED" | "FAILED";

/** Poll while a rotation moves, for at most this long. */
const POLL_MS = 3_000;
const POLL_FOR_MS = 5 * 60_000;

/**
 * The device's broker credential: when it last changed, any rotation in
 * progress, and the button to start one. Times arrive preformatted by the
 * server page, like the rest of the device header.
 */
export function CredentialRotationPanel({
  deviceId,
  online,
  enrolled,
  canRotate,
  state,
  inFlight,
  rotatedAt,
  updatedAt,
  error,
}: {
  deviceId: string;
  online: boolean;
  /** Enrolled and not revoked. */
  enrolled: boolean;
  canRotate: boolean;
  state: RotationState | null;
  /** In progress and not stalled; a stalled SWITCHED may be retried. */
  inFlight: boolean;
  rotatedAt: string | null;
  updatedAt: string | null;
  error: string | null;
}) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!inFlight) return;
    const started = Date.now();
    const timer = setInterval(() => {
      if (Date.now() - started > POLL_FOR_MS) clearInterval(timer);
      else router.refresh();
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [inFlight, router]);

  let status: string;
  switch (state) {
    case "REQUESTED":
      status = online
        ? "Rotation requested, sending the new password…"
        : "Rotation requested. It starts when the device comes online.";
      break;
    case "SENT":
      status = "Waiting for the agent to save the new password…";
      break;
    case "SWITCHED":
      status = inFlight
        ? "Broker switched. Waiting for the agent to reconnect with the new password…"
        : `The broker switched to the new password ${updatedAt ?? ""}, but the agent has not reconnected with it yet. It will use it when it does.`;
      break;
    case "FAILED":
      status = `Last rotation failed${updatedAt ? ` (${updatedAt})` : ""}: ${error ?? "unknown error"}`;
      break;
    default:
      status = rotatedAt ? `Rotated ${rotatedAt}.` : "Never rotated: still the password issued at enrollment.";
  }

  return (
    <div className="flex flex-col gap-2 text-sm">
      <div>
        <div className="text-xs text-muted-foreground">Broker credential</div>
        <p className={state === "FAILED" ? "text-destructive" : undefined}>{status}</p>
        {state !== "COMPLETED" && state !== null && rotatedAt && (
          <p className="text-xs text-muted-foreground">Last rotated {rotatedAt}.</p>
        )}
      </div>
      {canRotate && enrolled && (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            disabled={pending || inFlight}
            onClick={() =>
              start(async () => {
                const res = await rotateDeviceCredentialAction(deviceId);
                setMessage(res.ok ? null : (res.error ?? "Rotation failed"));
                router.refresh();
              })
            }
          >
            {pending ? "Requesting…" : inFlight ? "Rotating…" : "Rotate credential"}
          </Button>
          <span className="text-xs text-muted-foreground">
            Issues a new broker password. The device keeps its old one until the new one works.
          </span>
          {message && (
            <span role="alert" className="text-xs text-destructive">
              {message}
            </span>
          )}
        </div>
      )}
    </div>
  );
}
