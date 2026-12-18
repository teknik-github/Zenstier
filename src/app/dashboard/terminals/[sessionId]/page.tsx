import type { ReactNode } from "react";
import Link from "next/link";
import { notFound } from "next/navigation";
import { requirePermissionPage } from "@/server/modules/teams/context";
import { recordingSession } from "@/server/modules/terminal/terminal.service";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { TerminalReplay } from "@/components/devices/terminal-replay";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function stamp(d: Date) {
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function duration(from: Date, to: Date) {
  const sec = Math.max(0, Math.round((to.getTime() - from.getTime()) / 1000));
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`;
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
}

function kb(bytes: number) {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KB`;
}

/**
 * Replay of a recorded terminal session, for auditors. This page shows only
 * session details; the output is fetched (and the viewing audited) by the
 * player from /api/terminal/{id}/recording.
 */
export default async function TerminalReplayPage({
  params,
}: {
  params: Promise<{ sessionId: string }>;
}) {
  const ctx = await requirePermissionPage("terminal:read_transcripts");
  const { sessionId } = await params;
  if (!UUID.test(sessionId)) notFound();

  // Team-scoped: another team's session is a 404, not a 403.
  const s = await recordingSession(ctx.team.id, sessionId);
  if (!s) notFound();

  const rows: [string, ReactNode][] = [
    [
      "Device",
      <Link key="d" href={`/dashboard/devices/${s.device.deviceId}`} className="underline underline-offset-2">
        {s.device.name}
      </Link>,
    ],
    ["User", s.user.name ? `${s.user.name} (${s.user.email})` : s.user.email],
    ["Opened", stamp(s.openedAt)],
    ["Closed", s.closedAt ? `${stamp(s.closedAt)} · after ${duration(s.openedAt, s.closedAt)}` : "still open"],
    ["Close reason", s.closedAt ? (s.closeReason ?? "closed") : "—"],
    ["Exit code", s.exitCode ?? "—"],
    ["Size", `${s.cols} × ${s.rows}`],
    ["Recorded", kb(s.transcriptBytes)],
  ];

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <div className="flex flex-wrap items-center gap-3">
        <Link href="/dashboard/history" className="text-sm text-muted-foreground hover:underline">
          ← Audit log
        </Link>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            Terminal session on {s.device.name}
            {!s.closedAt && <Badge variant="secondary">open</Badge>}
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1.5 text-sm sm:grid-cols-[max-content_1fr_max-content_1fr]">
            {rows.map(([label, value]) => (
              <div key={label} className="contents">
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="min-w-0 break-words tabular-nums">{value}</dd>
              </div>
            ))}
          </dl>

          {s.transcriptFull && (
            <p role="note" className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
              Transcript truncated: recording stopped at the size limit, so the replay ends before the session
              did.
            </p>
          )}
          <p className="text-xs text-muted-foreground">
            Only screen output is recorded, never keystrokes. Replay uses the size the session was opened with;
            later window resizes are not recorded. Viewing or downloading a recording is itself recorded in the
            audit log.
          </p>

          {s.closedAt ? (
            <>
              <div className="flex flex-wrap gap-4 text-sm">
                <a
                  href={`/api/terminal/${s.id}/recording?format=cast`}
                  className="underline underline-offset-2"
                  title="asciicast v2, plays with `asciinema play`"
                >
                  Download .cast
                </a>
                <a href={`/api/terminal/${s.id}/transcript`} className="underline underline-offset-2">
                  Download raw transcript
                </a>
              </div>
              <TerminalReplay sessionId={s.id} cols={s.cols} rows={s.rows} />
            </>
          ) : (
            <p className="text-sm text-muted-foreground">
              This session is still open. It can be replayed after it closes.
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
