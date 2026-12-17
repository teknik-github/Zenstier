"use client";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useEventStream } from "@/components/realtime/event-stream";

export interface PatchRunRow {
  commandId: string;
  device: string;
  deviceId: string;
  scope: "security" | "all" | "packages";
  status: string;
  exitCode: number | null;
  createdAt: string;
  finishedAt: string | null;
  error: string | null;
  /** Tails only; the full output stays on the command row. */
  stdout: string;
  stderr: string;
}

const LIVE_TAIL = 4_000;

function statusVariant(status: string) {
  if (status === "SUCCEEDED") return "default" as const;
  if (status === "FAILED" || status === "TIMEOUT") return "destructive" as const;
  return "secondary" as const;
}

/** The latest patch commands, with live status from the event stream. */
export function PatchRuns({ runs }: { runs: PatchRunRow[] }) {
  const { runs: live } = useEventStream();

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Recent patch runs</CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        {runs.length === 0 ? (
          <p className="text-sm text-muted-foreground">No patch runs yet.</p>
        ) : (
          runs.map((r) => {
            const l = live[r.commandId];
            // Live runs carry "running"/"queued" until the result's enum
            // status lands; history rows are enum values.
            const status = (l ? l.status : r.status).toUpperCase();
            const exitCode = l?.finished ? l.exitCode : r.exitCode;
            // Streamed chunks interleave stdout and stderr as they happened.
            const streamed = l?.lines.map((line) => line.data).join("") ?? "";
            const output = streamed
              ? streamed.length > LIVE_TAIL
                ? `…${streamed.slice(-LIVE_TAIL)}`
                : streamed
              : [r.stdout, r.stderr].filter(Boolean).join("\n");
            return (
              <details key={r.commandId} className="rounded-lg border p-3">
                <summary className="flex cursor-pointer flex-wrap items-center gap-2 text-sm">
                  <span className="font-medium">{r.device}</span>
                  <Badge variant="outline">
                    {r.scope === "security" ? "security updates" : r.scope === "packages" ? "vulnerable packages" : "all updates"}
                  </Badge>
                  <Badge variant={statusVariant(status)}>{status.toLowerCase()}</Badge>
                  {exitCode !== null && exitCode !== undefined && (
                    <span className="text-xs text-muted-foreground">exit {exitCode}</span>
                  )}
                  <span className="ml-auto text-xs text-muted-foreground">
                    {new Date(r.createdAt).toLocaleString()}
                  </span>
                </summary>
                {(l?.error ?? r.error) && (
                  <p className="mt-2 text-xs text-destructive">{l?.error ?? r.error}</p>
                )}
                <pre className="mt-2 max-h-80 overflow-auto rounded bg-muted p-2 font-mono text-xs whitespace-pre-wrap">
                  {output || "No output yet."}
                </pre>
              </details>
            );
          })
        )}
      </CardContent>
    </Card>
  );
}
