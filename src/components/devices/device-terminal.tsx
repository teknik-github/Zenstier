"use client";

import { useCallback, useEffect, useRef, useState, useTransition } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import type { Terminal } from "@xterm/xterm";
import type { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { closeTerminalAction, openTerminalAction } from "@/app/_actions/terminal";
import {
  ApprovalHeldNotice,
  type HeldRequest,
} from "@/components/approvals/approval-held-notice";
import { TERMINAL_GRANT_MINUTES } from "@/server/modules/approvals/request-payload";

export interface TerminalRow {
  id: string;
  openedAt: string;
  closedAt: string | null;
  closeReason: string | null;
  exitCode: number | null;
  transcriptBytes: number;
  transcriptFull: boolean;
  by: string;
  mine: boolean;
}

type Phase = "idle" | "opening" | "open" | "closed";

function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

function fromBase64(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function duration(from: string, to: string | null) {
  const sec = Math.round(((to ? new Date(to) : new Date()).getTime() - new Date(from).getTime()) / 1000);
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`;
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
}

export function DeviceTerminal({
  deviceId,
  online,
  idleMinutes,
  sessions,
  canAudit,
  approval,
}: {
  deviceId: string;
  online: boolean;
  idleMinutes: number;
  sessions: TerminalRow[];
  canAudit: boolean;
  /**
   * The caller's terminal request on this device under the approval policy:
   * one waiting for a decision, or an approved grant not yet spent.
   */
  approval?: { pending: HeldRequest | null; grantUntil: string | null };
}) {
  const router = useRouter();
  const hostRef = useRef<HTMLDivElement>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const sessionRef = useRef<string | null>(null);
  const sourceRef = useRef<EventSource | null>(null);
  const lastSeqRef = useRef(0);
  const [phase, setPhase] = useState<Phase>("idle");
  const [currentId, setCurrentId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [held, setHeld] = useState<HeldRequest | null>(approval?.pending ?? null);
  const [grantSpent, setGrantSpent] = useState(false);
  const [closing, startClosing] = useTransition();

  // Keystrokes are batched briefly and sent strictly in order: a fast typist
  // or a paste must never arrive reordered.
  const queueRef = useRef<Uint8Array[]>([]);
  const sendingRef = useRef<Promise<void>>(Promise.resolve());
  const flushTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const post = useCallback((body: unknown) => {
    const id = sessionRef.current;
    if (!id) return Promise.resolve();
    return fetch(`/api/terminal/${id}/input`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then((res) => {
      if (res.status === 410 || res.status === 404) setPhase("closed");
    });
  }, []);

  const flush = useCallback(() => {
    flushTimer.current = null;
    const parts = queueRef.current;
    queueRef.current = [];
    if (parts.length === 0) return;
    const total = parts.reduce((n, p) => n + p.length, 0);
    const joined = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      joined.set(p, off);
      off += p.length;
    }
    // Large pastes go in slices under the server's per-frame limit.
    for (let i = 0; i < joined.length; i += 12_000) {
      const slice = joined.subarray(i, i + 12_000);
      sendingRef.current = sendingRef.current
        .then(() => post({ t: "i", d: toBase64(slice) }))
        .catch(() => {});
    }
  }, [post]);

  const enqueue = useCallback(
    (bytes: Uint8Array) => {
      queueRef.current.push(bytes);
      if (!flushTimer.current) flushTimer.current = setTimeout(flush, 8);
    },
    [flush],
  );

  const ensureTerminal = useCallback(async () => {
    if (termRef.current) return termRef.current;
    // xterm touches the DOM on import, so it loads only in the browser.
    const [{ Terminal }, { FitAddon }] = await Promise.all([
      import("@xterm/xterm"),
      import("@xterm/addon-fit"),
    ]);
    const term = new Terminal({
      cursorBlink: true,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
      fontSize: 13,
      scrollback: 5000,
      theme: { background: "#0b0b0c" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(hostRef.current!);
    fit.fit();
    const encoder = new TextEncoder();
    term.onData((data) => enqueue(encoder.encode(data)));
    term.onBinary((data) => {
      const bytes = new Uint8Array(data.length);
      for (let i = 0; i < data.length; i++) bytes[i] = data.charCodeAt(i) & 0xff;
      enqueue(bytes);
    });
    let resizeTimer: ReturnType<typeof setTimeout> | null = null;
    term.onResize(({ cols, rows }) => {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => void post({ t: "r", cols, rows }), 150);
    });
    termRef.current = term;
    fitRef.current = fit;
    return term;
  }, [enqueue, post]);

  const attach = useCallback(
    async (sessionId: string) => {
      const term = await ensureTerminal();
      sourceRef.current?.close();
      sessionRef.current = sessionId;
      setCurrentId(sessionId);
      lastSeqRef.current = 0;
      term.reset();
      setPhase("open");
      setError(null);

      const source = new EventSource(`/api/terminal/${sessionId}/stream?after=0`);
      sourceRef.current = source;
      source.addEventListener("terminal.output", (e) => {
        const { seq, data } = JSON.parse((e as MessageEvent).data) as { seq: number; data: string };
        // Replay and live frames can overlap on (re)connect.
        if (seq <= lastSeqRef.current) return;
        lastSeqRef.current = seq;
        term.write(fromBase64(data));
      });
      source.addEventListener("terminal.exit", (e) => {
        const { reason } = JSON.parse((e as MessageEvent).data) as { reason: string };
        term.write(`\r\n\x1b[2m[session ended: ${reason}]\x1b[0m\r\n`);
        source.close();
        setPhase("closed");
        router.refresh();
      });
      term.focus();
      // The server knows the size the session was opened with; correct it
      // to this window's, which matters when resuming from another screen.
      void post({ t: "r", cols: term.cols, rows: term.rows });
    },
    [ensureTerminal, post, router],
  );

  async function open() {
    setError(null);
    setPhase("opening");
    const term = await ensureTerminal();
    fitRef.current?.fit();
    const res = await openTerminalAction(deviceId, term.cols, term.rows);
    if (!res.ok) {
      setError(res.error);
      setPhase("idle");
      return;
    }
    if ("approval" in res) {
      // Held: a second member must grant access before a shell opens.
      setHeld(res.approval);
      setPhase("idle");
      return;
    }
    setHeld(null);
    setGrantSpent(true);
    await attach(res.sessionId);
    router.refresh();
  }

  function close() {
    const id = sessionRef.current;
    if (!id) return;
    startClosing(async () => {
      await closeTerminalAction(id);
    });
  }

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const observer = new ResizeObserver(() => fitRef.current?.fit());
    observer.observe(host);
    return () => {
      observer.disconnect();
      // Leaving the page detaches; the shell keeps running until it is
      // closed, resumed or idles out, like a disconnected SSH session.
      sourceRef.current?.close();
      termRef.current?.dispose();
      termRef.current = null;
    };
  }, []);

  const resumable = sessions.filter(
    (s) => s.mine && !s.closedAt && !(s.id === currentId && phase === "open"),
  );

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        {phase !== "open" ? (
          <Button size="sm" onClick={open} disabled={!online || phase === "opening"}>
            {phase === "opening" ? "Opening…" : "Open terminal"}
          </Button>
        ) : (
          <Button size="sm" variant="outline" onClick={close} disabled={closing}>
            {closing ? "Closing…" : "Close session"}
          </Button>
        )}
        {resumable.map((s) => (
          <Button key={s.id} size="sm" variant="ghost" onClick={() => void attach(s.id)}>
            Resume session from {new Date(s.openedAt).toLocaleTimeString()}
          </Button>
        ))}
        <span className="text-xs text-muted-foreground">
          Root shell. Output is recorded for the audit log; keystrokes are not. Closes after{" "}
          {idleMinutes} minutes without input.
        </span>
      </div>
      {!online && <p className="text-sm text-muted-foreground">The device is offline.</p>}
      {held ? (
        <ApprovalHeldNotice
          held={held}
          what="Opening a terminal"
          approved={
            <p className="text-emerald-600">
              Approved: open the terminal now. The approval covers one session and lapses after{" "}
              {TERMINAL_GRANT_MINUTES} minutes.
            </p>
          }
        />
      ) : (
        approval?.grantUntil &&
        !grantSpent && (
          <p role="status" className="text-sm text-emerald-600">
            Access approved until{" "}
            {new Date(approval.grantUntil).toLocaleTimeString([], {
              hour: "2-digit",
              minute: "2-digit",
            })}
            : open the terminal now. The approval covers one session.
          </p>
        )
      )}
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}

      <div
        ref={hostRef}
        className="h-[28rem] overflow-hidden rounded-md bg-[#0b0b0c] p-2"
      />

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Opened</TableHead>
            <TableHead>By</TableHead>
            <TableHead>Duration</TableHead>
            <TableHead>Status</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {sessions.length === 0 && (
            <TableRow>
              <TableCell colSpan={5} className="text-center text-sm text-muted-foreground">
                No terminal sessions yet.
              </TableCell>
            </TableRow>
          )}
          {sessions.map((s) => (
            <TableRow key={s.id}>
              <TableCell className="text-xs whitespace-nowrap">
                {new Date(s.openedAt).toLocaleString()}
              </TableCell>
              <TableCell className="text-xs">{s.by}</TableCell>
              <TableCell className="text-xs">{duration(s.openedAt, s.closedAt)}</TableCell>
              <TableCell className="text-xs">
                {s.closedAt ? (
                  <span className="text-muted-foreground">{s.closeReason ?? "closed"}</span>
                ) : (
                  <Badge variant="secondary">open</Badge>
                )}
              </TableCell>
              <TableCell>
                {canAudit && s.closedAt && s.transcriptBytes > 0 && (
                  <div className="flex gap-3">
                    <Link
                      href={`/dashboard/terminals/${s.id}`}
                      className="text-xs underline underline-offset-2"
                    >
                      Replay
                    </Link>
                    <a
                      href={`/api/terminal/${s.id}/transcript`}
                      className="text-xs underline underline-offset-2"
                      title={s.transcriptFull ? "Recording stopped at the size limit" : undefined}
                    >
                      Transcript{s.transcriptFull ? " (truncated)" : ""}
                    </a>
                  </div>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
