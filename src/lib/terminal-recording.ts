/**
 * Timing for terminal session replay, shared by the player and the asciicast
 * export. Pure, so it runs in the browser, on the server and under
 * `node --experimental-strip-types` (see terminal-recording.test.mjs).
 *
 * Each stored frame carries the time the worker received it, or null for
 * frames recorded before timing existed. Playback is relative to the first
 * frame, never to the session's openedAt: that comes from the database clock
 * and the frame times from the worker's, so mixing them could invent a gap.
 */

/** Spacing for frames without a timestamp: fast, but still visibly sequential. */
export const UNTIMED_FRAME_MS = 50;

/** Idle gaps longer than this are shortened when compression is on. */
export const IDLE_CAP_MS = 2_000;

/**
 * Playback offset in ms of each frame, from the first frame at 0.
 *
 * The gap between two timed frames is their difference, clamped at 0 so a
 * reordered frame can never move playback backwards. Any gap touching an
 * untimed frame is UNTIMED_FRAME_MS. With `idleCapMs`, every gap is capped.
 */
export function frameTimeline(
  ats: readonly (number | null)[],
  idleCapMs: number | null = null,
): number[] {
  const out: number[] = [];
  let t = 0;
  let prev: number | null = null;
  for (let i = 0; i < ats.length; i++) {
    const at = ats[i] ?? null;
    if (i > 0) {
      let gap = at !== null && prev !== null ? Math.max(0, at - prev) : UNTIMED_FRAME_MS;
      if (idleCapMs !== null && gap > idleCapMs) gap = idleCapMs;
      t += gap;
    }
    out.push(t);
    prev = at;
  }
  return out;
}

/** How many frames are due at `positionMs`: frames with offset <= position. */
export function framesDueAt(timeline: readonly number[], positionMs: number): number {
  let lo = 0;
  let hi = timeline.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (timeline[mid]! <= positionMs) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** "0:07", "12:30", "1:02:03". */
export function formatPlaybackTime(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${ss}` : `${m}:${ss}`;
}

/** One frame of GET /api/terminal/{id}/recording. */
export interface RecordingFrame {
  seq: number;
  /** Epoch ms the worker received the frame; null if recorded before timing existed. */
  at: number | null;
  /** Raw output bytes, base64. Untrusted device data: write it to a terminal, never to the DOM. */
  d: string;
}

export interface AsciicastHeader {
  width: number;
  height: number;
  /** Unix seconds of the recording's start. */
  timestamp?: number;
  title?: string;
}

export interface RecordedFrame {
  at: number | null;
  data: Uint8Array;
}

/**
 * Asciicast v2 (newline-delimited JSON, as played by `asciinema play`).
 *
 * Event data must be text, but a frame boundary can split a multi-byte UTF-8
 * sequence, so bytes go through one streaming decoder: a split character is
 * emitted whole with the later frame. Invalid bytes become U+FFFD.
 */
export function toAsciicast(header: AsciicastHeader, frames: readonly RecordedFrame[]): string {
  const head: Record<string, unknown> = { version: 2, width: header.width, height: header.height };
  if (header.timestamp !== undefined) head.timestamp = Math.floor(header.timestamp);
  if (header.title) head.title = header.title;
  head.env = { TERM: "xterm-256color" };

  const lines = [JSON.stringify(head)];
  const timeline = frameTimeline(frames.map((f) => f.at));
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const seconds = (ms: number) => Number((ms / 1000).toFixed(3));
  for (let i = 0; i < frames.length; i++) {
    const text = decoder.decode(frames[i]!.data, { stream: true });
    if (text) lines.push(JSON.stringify([seconds(timeline[i]!), "o", text]));
  }
  const rest = decoder.decode();
  if (rest) lines.push(JSON.stringify([seconds(timeline.at(-1) ?? 0), "o", rest]));
  return lines.join("\n") + "\n";
}
