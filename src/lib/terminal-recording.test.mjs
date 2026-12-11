// Terminal replay timing and asciicast export.
//
// Run with: node --experimental-strip-types src/lib/terminal-recording.test.mjs
import assert from "node:assert/strict";
import {
  IDLE_CAP_MS,
  UNTIMED_FRAME_MS,
  formatPlaybackTime,
  frameTimeline,
  framesDueAt,
  toAsciicast,
} from "./terminal-recording.ts";

let failures = 0;
let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
  } catch (err) {
    failures++;
    console.error(`FAIL ${name}\n  ${err.message}`);
  }
}

const T0 = Date.UTC(2026, 11, 11, 12, 0, 0);
const bytes = (s) => new TextEncoder().encode(s);

test("timed frames play at their real gaps, from the first frame", () => {
  assert.deepEqual(frameTimeline([T0 + 500, T0 + 700, T0 + 1700]), [0, 200, 1200]);
});

test("empty and single-frame recordings", () => {
  assert.deepEqual(frameTimeline([]), []);
  assert.deepEqual(frameTimeline([T0]), [0]);
  assert.deepEqual(frameTimeline([null]), [0]);
});

test("frames without timing are spaced evenly", () => {
  assert.deepEqual(frameTimeline([null, null, null]), [0, UNTIMED_FRAME_MS, 2 * UNTIMED_FRAME_MS]);
});

test("a recording that gained timing mid-session falls back at the boundary", () => {
  // Old frames, then frames written after the migration.
  const t = frameTimeline([null, null, T0, T0 + 300]);
  assert.deepEqual(t, [0, UNTIMED_FRAME_MS, 2 * UNTIMED_FRAME_MS, 2 * UNTIMED_FRAME_MS + 300]);
  // A lone untimed frame between timed ones does not bridge their gap.
  assert.deepEqual(frameTimeline([T0, null, T0 + 10_000]), [0, UNTIMED_FRAME_MS, 2 * UNTIMED_FRAME_MS]);
});

test("a frame stamped earlier than its predecessor never rewinds playback", () => {
  assert.deepEqual(frameTimeline([T0 + 1000, T0 + 900, T0 + 1100]), [0, 0, 200]);
});

test("idle compression caps long pauses and leaves short ones", () => {
  const ats = [T0, T0 + 100, T0 + 60_000, T0 + 60_050];
  assert.deepEqual(frameTimeline(ats), [0, 100, 60_000, 60_050]);
  assert.deepEqual(frameTimeline(ats, IDLE_CAP_MS), [0, 100, 100 + IDLE_CAP_MS, 150 + IDLE_CAP_MS]);
  // The untimed fallback is below the cap and unaffected by it.
  assert.deepEqual(frameTimeline([null, null], IDLE_CAP_MS), [0, UNTIMED_FRAME_MS]);
});

test("framesDueAt counts frames at or before the position", () => {
  const t = [0, 0, 200, 1200];
  assert.equal(framesDueAt(t, -1), 0);
  assert.equal(framesDueAt(t, 0), 2);
  assert.equal(framesDueAt(t, 199), 2);
  assert.equal(framesDueAt(t, 200), 3);
  assert.equal(framesDueAt(t, 5000), 4);
  assert.equal(framesDueAt([], 10), 0);
});

test("formatPlaybackTime", () => {
  assert.equal(formatPlaybackTime(0), "0:00");
  assert.equal(formatPlaybackTime(7_900), "0:07");
  assert.equal(formatPlaybackTime(750_000), "12:30");
  assert.equal(formatPlaybackTime(3_723_000), "1:02:03");
  assert.equal(formatPlaybackTime(-5), "0:00");
});

test("asciicast v2 header and events", () => {
  const cast = toAsciicast(
    { width: 120, height: 32, timestamp: T0 / 1000 + 0.9, title: "web-1" },
    [
      { at: T0, data: bytes("$ ") },
      { at: T0 + 1234, data: bytes("ls\r\n") },
    ],
  );
  assert.ok(cast.endsWith("\n"));
  const lines = cast.trimEnd().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(lines[0], {
    version: 2,
    width: 120,
    height: 32,
    timestamp: T0 / 1000,
    title: "web-1",
    env: { TERM: "xterm-256color" },
  });
  assert.deepEqual(lines.slice(1), [
    [0, "o", "$ "],
    [1.234, "o", "ls\r\n"],
  ]);
});

test("asciicast keeps escape sequences and control bytes as JSON-escaped text", () => {
  const raw = "\x1b[31mred\x1b[0m\x07\"</script>";
  const cast = toAsciicast({ width: 80, height: 24 }, [{ at: null, data: bytes(raw) }]);
  const [, event] = cast.trimEnd().split("\n");
  assert.ok(!event.includes("\x1b"), "control bytes must be escaped in the JSON line");
  assert.deepEqual(JSON.parse(event), [0, "o", raw]);
});

test("asciicast rejoins a UTF-8 character split across frames", () => {
  const euro = bytes("€"); // e2 82 ac
  const cast = toAsciicast({ width: 80, height: 24 }, [
    { at: T0, data: new Uint8Array([0x61, euro[0]]) },
    { at: T0 + 10, data: new Uint8Array([euro[1], euro[2], 0x62]) },
  ]);
  const events = cast.trimEnd().split("\n").slice(1).map((l) => JSON.parse(l));
  assert.deepEqual(events, [
    [0, "o", "a"],
    [0.01, "o", "€b"],
  ]);
});

test("asciicast flushes a truncated trailing sequence instead of dropping it", () => {
  const cast = toAsciicast({ width: 80, height: 24 }, [{ at: T0, data: new Uint8Array([0x61, 0xe2, 0x82]) }]);
  const events = cast.trimEnd().split("\n").slice(1).map((l) => JSON.parse(l));
  assert.deepEqual(events, [
    [0, "o", "a"],
    [0, "o", "�"],
  ]);
});

test("asciicast of an empty recording is just the header", () => {
  const cast = toAsciicast({ width: 80, height: 24 }, []);
  assert.equal(cast.trimEnd().split("\n").length, 1);
});

console.log(`${passed} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
