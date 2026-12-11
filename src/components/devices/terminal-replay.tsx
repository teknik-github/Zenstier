"use client";

import { useEffect, useRef, useState } from "react";
import type { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { PauseIcon, PlayIcon, RotateCcwIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import {
  IDLE_CAP_MS,
  formatPlaybackTime,
  frameTimeline,
  framesDueAt,
  type RecordingFrame,
} from "@/lib/terminal-recording";

const SPEEDS = [1, 2, 4, 8] as const;
/** Full reset (RIS). Written into the stream rather than calling reset(), so
 * it lands after output that xterm has queued but not yet parsed. */
const RIS = new Uint8Array([0x1b, 0x63]);
const UI_UPDATE_MS = 100;

function fromBase64(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/**
 * Playback state, mutated outside React's render: frames are written to
 * xterm from animation-frame callbacks, and React only mirrors the clock.
 */
interface Engine {
  term: Terminal | null;
  frames: Uint8Array[];
  ats: (number | null)[];
  timeline: number[];
  /** Frames handed to xterm since the last reset. */
  index: number;
  position: number;
  speed: number;
  raf: number | null;
  // Seeks are coalesced: while one rewrite is being parsed, only the most
  // recent target is kept, so dragging the bar does not queue full replays.
  seekBusy: boolean;
  seekWanted: number | null;
}

function newEngine(): Engine {
  return {
    term: null,
    frames: [],
    ats: [],
    timeline: [],
    index: 0,
    position: 0,
    speed: 1,
    raf: null,
    seekBusy: false,
    seekWanted: null,
  };
}

const endOf = (e: Engine) => e.timeline.at(-1) ?? 0;

/** Hands frames [index, due) to xterm. */
function writeUpTo(e: Engine, due: number) {
  if (!e.term || due <= e.index) return;
  e.term.write(concat(e.frames.slice(e.index, due)));
  e.index = due;
}

function applySeek(e: Engine) {
  const target = e.seekWanted;
  if (!e.term || target === null) return;
  e.seekWanted = null;
  const due = framesDueAt(e.timeline, target);
  if (due === e.index) return;
  const parts: Uint8Array[] = [];
  let from = e.index;
  if (due < from) {
    parts.push(RIS);
    from = 0;
  }
  parts.push(...e.frames.slice(from, due));
  e.index = due;
  e.seekBusy = true;
  e.term.write(concat(parts), () => {
    e.seekBusy = false;
    applySeek(e);
  });
}

/** Advances the clock each animation frame until the end or a pause. */
function runLoop(e: Engine, onProgress: (position: number, done: boolean) => void) {
  let last: number | null = null;
  let lastUi = 0;
  const step = (now: number) => {
    const end = endOf(e);
    e.position = Math.min(end, e.position + (now - (last ?? now)) * e.speed);
    last = now;
    if (e.seekWanted === null) writeUpTo(e, framesDueAt(e.timeline, e.position));
    const done = e.position >= end && e.index >= e.frames.length;
    if (done) {
      e.raf = null;
      onProgress(e.position, true);
      return;
    }
    if (now - lastUi >= UI_UPDATE_MS) {
      lastUi = now;
      onProgress(e.position, false);
    }
    e.raf = requestAnimationFrame(step);
  };
  e.raf = requestAnimationFrame(step);
}

type Load =
  | { state: "loading" }
  | { state: "error"; message: string }
  | { state: "ready"; frames: Uint8Array[]; ats: (number | null)[] };

/**
 * Plays back a closed terminal session. Output is untrusted device data and
 * only ever reaches xterm's parser, which draws it; nothing is put into the
 * DOM as HTML, and the terminal takes no input.
 */
export function TerminalReplay({
  sessionId,
  cols,
  rows,
}: {
  sessionId: string;
  cols: number;
  rows: number;
}) {
  const hostRef = useRef<HTMLDivElement>(null);
  const [load, setLoad] = useState<Load>({ state: "loading" });

  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<(typeof SPEEDS)[number]>(1);
  const [compress, setCompress] = useState(true);
  const [position, setPosition] = useState(0);
  const [duration, setDuration] = useState(0);

  const engineRef = useRef<Engine>(newEngine());

  useEffect(() => {
    const e = engineRef.current;
    let cancelled = false;
    const abort = new AbortController();
    (async () => {
      try {
        const res = await fetch(`/api/terminal/${encodeURIComponent(sessionId)}/recording`, {
          cache: "no-store",
          signal: abort.signal,
        });
        const body = (await res.json().catch(() => null)) as
          | { frames?: RecordingFrame[]; error?: string }
          | null;
        if (!res.ok || !body?.frames) {
          throw new Error(body?.error ?? `Could not load the recording (${res.status})`);
        }
        // xterm touches the DOM on import, so it loads only in the browser.
        const { Terminal } = await import("@xterm/xterm");
        if (cancelled || !hostRef.current) return;
        const term = new Terminal({
          cols,
          rows,
          disableStdin: true,
          cursorBlink: false,
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          fontSize: 13,
          scrollback: 5000,
          theme: { background: "#0b0b0c" },
          // OSC 8 hyperlinks come from the device; never let one navigate.
          linkHandler: { activate: () => {}, allowNonHttpProtocols: false },
        });
        term.open(hostRef.current);

        const frames = body.frames.map((f) => fromBase64(f.d));
        const ats = body.frames.map((f) => (typeof f.at === "number" ? f.at : null));
        Object.assign(e, newEngine(), { term, frames, ats, timeline: frameTimeline(ats, IDLE_CAP_MS) });
        // Whatever is due at 0:00 (usually the first prompt) shows before play.
        writeUpTo(e, framesDueAt(e.timeline, 0));
        setDuration(endOf(e));
        setLoad({ state: "ready", frames, ats });
      } catch (err) {
        if (!cancelled) setLoad({ state: "error", message: err instanceof Error ? err.message : String(err) });
      }
    })();
    return () => {
      cancelled = true;
      abort.abort();
      if (e.raf !== null) cancelAnimationFrame(e.raf);
      e.term?.dispose();
      Object.assign(e, newEngine());
    };
  }, [sessionId, cols, rows]);

  function seek(target: number) {
    const e = engineRef.current;
    e.position = target;
    setPosition(target);
    e.seekWanted = target;
    if (!e.seekBusy) applySeek(e);
  }

  function pause() {
    const e = engineRef.current;
    if (e.raf !== null) cancelAnimationFrame(e.raf);
    e.raf = null;
    setPlaying(false);
    setPosition(e.position);
  }

  function play() {
    const e = engineRef.current;
    if (!e.term) return;
    if (e.position >= endOf(e) && e.index >= e.frames.length) seek(0);
    setPlaying(true);
    if (e.raf === null) {
      runLoop(e, (pos, done) => {
        setPosition(pos);
        if (done) setPlaying(false);
      });
    }
  }

  function changeSpeed(next: (typeof SPEEDS)[number]) {
    engineRef.current.speed = next;
    setSpeed(next);
  }

  function changeCompress(next: boolean) {
    // Keep the screen where it is: move the clock to the last drawn frame's
    // time on the new timeline instead of redrawing.
    const e = engineRef.current;
    e.timeline = frameTimeline(e.ats, next ? IDLE_CAP_MS : null);
    e.position = e.index > 0 ? e.timeline[e.index - 1]! : 0;
    setPosition(e.position);
    setDuration(endOf(e));
    setCompress(next);
  }

  const ready = load.state === "ready";
  const empty = ready && load.frames.length === 0;
  const untimed = ready && load.ats.some((a) => a === null);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <Button
          size="sm"
          onClick={playing ? pause : play}
          disabled={!ready || empty}
        >
          {playing ? <PauseIcon /> : <PlayIcon />}
          {playing ? "Pause" : "Play"}
        </Button>
        <Button
          size="icon-sm"
          variant="ghost"
          onClick={() => seek(0)}
          disabled={!ready || empty}
          aria-label="Restart"
          title="Restart"
        >
          <RotateCcwIcon />
        </Button>

        <ToggleGroup
          multiple={false}
          value={[String(speed)]}
          onValueChange={(value) => {
            const n = Number(value[0]);
            if (SPEEDS.includes(n as (typeof SPEEDS)[number])) changeSpeed(n as (typeof SPEEDS)[number]);
          }}
          variant="outline"
          size="sm"
          spacing={0}
          aria-label="Playback speed"
          disabled={!ready}
        >
          {SPEEDS.map((s) => (
            <ToggleGroupItem key={s} value={String(s)} className="px-2.5 tabular-nums">
              {s}×
            </ToggleGroupItem>
          ))}
        </ToggleGroup>

        <label className="flex items-center gap-2 text-sm">
          <Checkbox
            checked={compress}
            onCheckedChange={(v) => changeCompress(v === true)}
            disabled={!ready}
          />
          Shorten pauses to {IDLE_CAP_MS / 1000}s
        </label>
      </div>

      <div className="flex items-center gap-3">
        <span className="w-16 text-right text-xs tabular-nums text-muted-foreground">
          {formatPlaybackTime(position)}
        </span>
        <input
          type="range"
          min={0}
          max={Math.max(1, Math.round(duration))}
          step={1}
          value={Math.round(position)}
          onChange={(e) => seek(Number(e.target.value))}
          disabled={!ready || empty}
          aria-label="Playback position"
          aria-valuetext={`${formatPlaybackTime(position)} of ${formatPlaybackTime(duration)}`}
          className="h-1.5 flex-1 cursor-pointer accent-primary disabled:cursor-default"
        />
        <span className="w-16 text-xs tabular-nums text-muted-foreground">
          {formatPlaybackTime(duration)}
        </span>
      </div>

      {load.state === "error" && (
        <p role="alert" className="text-sm text-destructive">
          {load.message}
        </p>
      )}
      {load.state === "loading" && <p className="text-sm text-muted-foreground">Loading recording…</p>}
      {empty && <p className="text-sm text-muted-foreground">No output was recorded for this session.</p>}
      {untimed && (
        <p className="text-xs text-muted-foreground">
          Some output was recorded before per-frame timing existed; it plays back at an even pace.
        </p>
      )}

      <div className="overflow-auto rounded-md bg-[#0b0b0c] p-2">
        <div ref={hostRef} className="w-fit" />
      </div>
    </div>
  );
}
