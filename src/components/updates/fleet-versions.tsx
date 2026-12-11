import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

export interface VersionRowView {
  version: string | null;
  arch: string | null;
  online: number;
  offline: number;
  outdated: boolean | null;
}

function Stat({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <div className="rounded-lg border p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-2xl font-semibold tabular-nums">{value}</p>
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

export function FleetVersions({
  total,
  online,
  outdated,
  releases,
  versions,
}: {
  total: number;
  online: number;
  outdated: number;
  releases: { arch: string; version: string }[];
  versions: VersionRowView[];
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Fleet versions</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-3">
          <Stat label="Devices" value={total} hint={`${online} online`} />
          <Stat
            label="Outdated"
            value={outdated}
            hint={outdated ? "behind the signed release for their arch" : "everything with a release is current"}
          />
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">Signed releases</p>
            {releases.length === 0 ? (
              <p className="mt-1 text-sm text-muted-foreground">
                None. Build and sign one with <code>pnpm agent:release sign</code>.
              </p>
            ) : (
              <ul className="mt-1 space-y-0.5 text-sm">
                {releases.map((r) => (
                  <li key={r.arch} className="flex justify-between gap-2">
                    <span className="text-muted-foreground">{r.arch}</span>
                    <span className="font-mono">{r.version}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        {versions.length === 0 ? (
          <p className="text-sm text-muted-foreground">No devices yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Agent version</TableHead>
                  <TableHead>Arch</TableHead>
                  <TableHead className="text-right">Online</TableHead>
                  <TableHead className="text-right">Offline</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {versions.map((v) => (
                  <TableRow key={`${v.version ?? ""}:${v.arch ?? ""}`}>
                    <TableCell className="font-mono">{v.version ?? "unknown"}</TableCell>
                    <TableCell>{v.arch ?? "unknown"}</TableCell>
                    <TableCell className="text-right tabular-nums">{v.online}</TableCell>
                    <TableCell className="text-right tabular-nums text-muted-foreground">
                      {v.offline}
                    </TableCell>
                    <TableCell>
                      {v.outdated === true ? (
                        <Badge variant="secondary">outdated</Badge>
                      ) : v.outdated === false ? (
                        <Badge variant="outline">current</Badge>
                      ) : (
                        <span className="text-xs text-muted-foreground">
                          {v.arch && v.version ? "no release for this arch" : "not reported"}
                        </span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
