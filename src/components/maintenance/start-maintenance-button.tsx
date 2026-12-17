"use client";

import * as React from "react";
import { WrenchIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { startMaintenanceNowAction } from "@/app/_actions/maintenance";
import { MAINTENANCE_LIMITS } from "@/lib/maintenance";

const HOURS = MAINTENANCE_LIMITS.quickHours;
const labels = Object.fromEntries(HOURS.map((h) => [String(h), `${h} hour${h === 1 ? "" : "s"}`]));

/**
 * "Start maintenance now for N hours" on one device or one group. Creates a
 * one-off window that holds back alerts; it is audited and listed on the
 * maintenance page, where it can be ended early.
 */
export function StartMaintenanceButton({
  target,
  label,
}: {
  target: { kind: "device"; deviceId: string } | { kind: "group"; groupId: string };
  label: string;
}) {
  const [hours, setHours] = React.useState("2");
  const [pending, start] = React.useTransition();
  const [message, setMessage] = React.useState<{ ok: boolean; text: string } | null>(null);

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select value={hours} items={labels} onValueChange={(v) => v && setHours(v)}>
        <SelectTrigger size="sm" className="w-28" aria-label="Maintenance duration">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {HOURS.map((h) => (
            <SelectItem key={h} value={String(h)}>
              {labels[String(h)]}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Button
        size="sm"
        variant="outline"
        disabled={pending}
        onClick={() =>
          start(async () => {
            const res = await startMaintenanceNowAction(target, Number(hours));
            setMessage(
              res.ok
                ? { ok: true, text: `${label} is in maintenance for ${labels[hours]}. Alerts are held back until it ends.` }
                : { ok: false, text: res.error ?? "Could not start maintenance" },
            );
          })
        }
      >
        <WrenchIcon />
        {pending ? "Starting…" : "Start maintenance now"}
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
