import Link from "next/link";
import { WrenchIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { formatUtc } from "@/lib/maintenance";

/** "In maintenance" marker for device rows. Times are UTC, like schedules. */
export function MaintenanceBadge({ until }: { until: string }) {
  return (
    <Badge
      variant="outline"
      className="border-amber-500/50 text-xs text-amber-700 dark:text-amber-400"
      title={`In a maintenance window until ${formatUtc(new Date(until))}`}
    >
      <WrenchIcon />
      in maintenance
    </Badge>
  );
}

export interface BannerWindow {
  id: string;
  name: string;
  until: string;
  createdBy: string;
  suppressAlerts: boolean;
}

/** Device page banner: which windows hold the device, who opened them, until when. */
export function MaintenanceBanner({ windows }: { windows: BannerWindow[] }) {
  if (windows.length === 0) return null;
  const silenced = windows.some((w) => w.suppressAlerts);
  return (
    <div
      role="status"
      className="flex flex-col gap-1 rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm"
    >
      <p className="flex items-center gap-2 font-medium">
        <WrenchIcon className="size-4 shrink-0" aria-hidden />
        In maintenance until {formatUtc(new Date(windows[0]!.until))}
      </p>
      <ul className="text-muted-foreground">
        {windows.map((w) => (
          <li key={w.id}>
            {w.name} · opened by {w.createdBy} · until {formatUtc(new Date(w.until))}
            {w.suppressAlerts ? " · alerts held back" : ""}
          </li>
        ))}
      </ul>
      <p className="text-xs text-muted-foreground">
        {silenced
          ? "Alerts on this device do not notify while the window is open; any still breached fire when it closes. "
          : ""}
        Interactive commands are not affected.{" "}
        <Link href="/dashboard/maintenance" className="underline underline-offset-2">
          Maintenance windows
        </Link>
      </p>
    </div>
  );
}
