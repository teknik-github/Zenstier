import Link from "next/link";
import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

export interface UpdateRollbackView {
  id: string;
  /** Omitted on the device's own page. */
  device?: { name: string; deviceId: string };
  /** The release that failed, and the version running again. */
  failed: string;
  restored: string;
  code: string | null;
  reason: string;
  at: string;
}

const CODE_LABELS: Record<string, string> = {
  unconfirmed: "never confirmed",
  crash_loop: "crash loop",
  service_failed: "service failed",
};

function utc(iso: string) {
  return `${iso.replace("T", " ").slice(0, 16)} UTC`;
}

/**
 * Automatic rollbacks of failed self-updates, as the restored agents reported
 * them. The agent puts its previous binary back when a new one does not
 * connect to the broker in time or keeps crashing.
 */
export function UpdateRollbacks({ rollbacks }: { rollbacks: UpdateRollbackView[] }) {
  const showDevice = rollbacks.some((r) => r.device);
  return (
    <div className="overflow-x-auto rounded-lg border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>When</TableHead>
            {showDevice && <TableHead>Device</TableHead>}
            <TableHead>Failed release</TableHead>
            <TableHead>Restored</TableHead>
            <TableHead>Why</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rollbacks.map((r) => (
            <TableRow key={r.id}>
              <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{utc(r.at)}</TableCell>
              {showDevice && (
                <TableCell>
                  {r.device ? (
                    <Link href={`/dashboard/devices/${r.device.deviceId}`} className="hover:underline">
                      {r.device.name}
                    </Link>
                  ) : null}
                </TableCell>
              )}
              <TableCell className="font-mono">{r.failed}</TableCell>
              <TableCell className="font-mono">{r.restored}</TableCell>
              <TableCell className="max-w-md">
                <div className="flex flex-wrap items-center gap-2">
                  {r.code && <Badge variant="outline">{CODE_LABELS[r.code] ?? r.code}</Badge>}
                  <span className="text-xs text-muted-foreground">{r.reason}</span>
                </div>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
