// node --experimental-strip-types src/lib/maintenance.test.mjs
import assert from "node:assert/strict";
import { CronExpressionParser } from "cron-parser";
import {
  activeWindows,
  inMaintenance,
  isExpired,
  nextWindowStart,
  openOccurrence,
  upcomingOccurrences,
  validateWindow,
  windowCovers,
} from "./maintenance.ts";

// The same adapter as modules/maintenance/maintenance.service.ts.
const parse = (cron, at) => CronExpressionParser.parse(cron, { tz: "UTC", currentDate: at });
const cron = {
  prev(expr, at) {
    try {
      return parse(expr, new Date(at.getTime() + 1)).prev().toDate();
    } catch {
      return null;
    }
  },
  next(expr, at) {
    try {
      return parse(expr, at).next().toDate();
    } catch {
      return null;
    }
  },
};

const T = (s) => new Date(s);
let n = 0;
function win(over = {}) {
  n++;
  return {
    id: `w${n}`,
    enabled: true,
    scope: "ALL",
    groupIds: [],
    deviceIds: [],
    kind: "ONE_OFF",
    startsAt: null,
    endsAt: null,
    cron: null,
    durationMinutes: null,
    until: null,
    ...over,
  };
}
const dev = { id: "d1", groupIds: ["g1"] };
const other = { id: "d2", groupIds: ["g2"] };

let passed = 0;
function test(name, fn) {
  fn();
  passed++;
  console.log(`ok - ${name}`);
}

test("one-off: start inclusive, end exclusive", () => {
  const w = win({ startsAt: T("2026-12-17T10:00:00Z"), endsAt: T("2026-12-17T12:00:00Z") });
  assert.equal(openOccurrence(w, T("2026-12-17T09:59:59Z"), cron), null);
  assert.ok(openOccurrence(w, T("2026-12-17T10:00:00Z"), cron));
  assert.ok(openOccurrence(w, T("2026-12-17T11:59:59Z"), cron));
  assert.equal(openOccurrence(w, T("2026-12-17T12:00:00Z"), cron), null);
});

test("disabled windows are never open and have no occurrences", () => {
  const w = win({ enabled: false, startsAt: T("2026-12-17T10:00:00Z"), endsAt: T("2026-12-17T12:00:00Z") });
  assert.equal(openOccurrence(w, T("2026-12-17T11:00:00Z"), cron), null);
  assert.deepEqual(activeWindows([w], dev, T("2026-12-17T11:00:00Z"), cron), []);
  assert.deepEqual(upcomingOccurrences(w, T("2026-12-17T09:00:00Z"), cron), []);
});

test("recurring: daily 02:00 for 60 minutes", () => {
  const w = win({ kind: "RECURRING", cron: "0 2 * * *", durationMinutes: 60 });
  assert.equal(openOccurrence(w, T("2026-12-17T01:59:00Z"), cron), null);
  const o = openOccurrence(w, T("2026-12-17T02:00:00Z"), cron);
  assert.equal(o.start.toISOString(), "2026-12-17T02:00:00.000Z");
  assert.equal(o.end.toISOString(), "2026-12-17T03:00:00.000Z");
  assert.ok(openOccurrence(w, T("2026-12-17T02:59:59Z"), cron));
  assert.equal(openOccurrence(w, T("2026-12-17T03:00:00Z"), cron), null);
});

test("recurring window crossing midnight is open on both sides of it", () => {
  const w = win({ kind: "RECURRING", cron: "0 23 * * *", durationMinutes: 180 });
  assert.ok(openOccurrence(w, T("2026-12-17T23:30:00Z"), cron));
  const after = openOccurrence(w, T("2026-12-18T01:30:00Z"), cron);
  assert.equal(after.start.toISOString(), "2026-12-17T23:00:00.000Z");
  assert.equal(after.end.toISOString(), "2026-12-18T02:00:00.000Z");
  assert.equal(openOccurrence(w, T("2026-12-18T02:00:00Z"), cron), null);
  assert.equal(openOccurrence(w, T("2026-12-18T22:59:00Z"), cron), null);
});

test("weekly window on Sunday crossing into Monday", () => {
  // 2026-12-20 is a Sunday.
  const w = win({ kind: "RECURRING", cron: "0 22 * * 0", durationMinutes: 240 });
  assert.ok(openOccurrence(w, T("2026-12-21T01:00:00Z"), cron));
  assert.equal(openOccurrence(w, T("2026-12-21T02:00:00Z"), cron), null);
  assert.equal(openOccurrence(w, T("2026-12-19T23:00:00Z"), cron), null);
});

test("overlapping occurrences of one window read as one long window", () => {
  const w = win({ kind: "RECURRING", cron: "0 * * * *", durationMinutes: 90 });
  const o = openOccurrence(w, T("2026-12-17T10:45:00Z"), cron);
  assert.equal(o.start.toISOString(), "2026-12-17T10:00:00.000Z");
  assert.equal(o.end.toISOString(), "2026-12-17T11:30:00.000Z");
});

test("until is a hard expiry and truncates the last occurrence", () => {
  const w = win({ kind: "RECURRING", cron: "0 2 * * *", durationMinutes: 120, until: T("2026-12-18T03:00:00Z") });
  const o = openOccurrence(w, T("2026-12-18T02:30:00Z"), cron);
  assert.equal(o.end.toISOString(), "2026-12-18T03:00:00.000Z");
  assert.equal(openOccurrence(w, T("2026-12-18T03:00:00Z"), cron), null);
  assert.equal(openOccurrence(w, T("2026-12-19T02:30:00Z"), cron), null);
  assert.ok(isExpired(w, T("2026-12-18T03:00:00Z")));
  assert.ok(!isExpired(w, T("2026-12-18T02:59:00Z")));
  const up = upcomingOccurrences(w, T("2026-12-16T12:00:00Z"), cron, 5);
  assert.deepEqual(
    up.map((x) => [x.start.toISOString(), x.end.toISOString()]),
    [
      ["2026-12-17T02:00:00.000Z", "2026-12-17T04:00:00.000Z"],
      ["2026-12-18T02:00:00.000Z", "2026-12-18T03:00:00.000Z"],
    ],
  );
});

test("one-off expiry", () => {
  const w = win({ startsAt: T("2026-12-17T10:00:00Z"), endsAt: T("2026-12-17T12:00:00Z") });
  assert.ok(isExpired(w, T("2026-12-17T12:00:00Z")));
  assert.ok(!isExpired(w, T("2026-12-17T11:00:00Z")));
  assert.deepEqual(upcomingOccurrences(w, T("2026-12-17T12:00:00Z"), cron), []);
  assert.equal(upcomingOccurrences(w, T("2026-12-17T11:00:00Z"), cron).length, 1);
});

test("UTC semantics: no shift across European or US DST changes", () => {
  // Europe moves clocks on 2027-03-28, the US on 2027-03-14.
  const w = win({ kind: "RECURRING", cron: "30 1 * * *", durationMinutes: 60 });
  for (const day of ["2027-03-13", "2027-03-14", "2027-03-15", "2027-03-27", "2027-03-28", "2027-03-29"]) {
    const o = openOccurrence(w, T(`${day}T01:45:00Z`), cron);
    assert.equal(o.start.toISOString(), `${day}T01:30:00.000Z`, day);
    assert.equal(o.end.getTime() - o.start.getTime(), 60 * 60_000);
  }
  const up = upcomingOccurrences(w, T("2027-03-27T12:00:00Z"), cron, 3);
  assert.deepEqual(
    up.map((x) => x.start.toISOString()),
    ["2027-03-28T01:30:00.000Z", "2027-03-29T01:30:00.000Z", "2027-03-30T01:30:00.000Z"],
  );
});

test("scope: all, groups, devices", () => {
  assert.ok(windowCovers(win(), dev));
  assert.ok(windowCovers(win({ scope: "GROUPS", groupIds: ["g1"] }), dev));
  assert.ok(!windowCovers(win({ scope: "GROUPS", groupIds: ["g1"] }), other));
  assert.ok(windowCovers(win({ scope: "DEVICES", deviceIds: ["d2"] }), other));
  assert.ok(!windowCovers(win({ scope: "DEVICES", deviceIds: ["d2"] }), dev));
  // A device with no group is never in a group-scoped window.
  assert.ok(!windowCovers(win({ scope: "GROUPS", groupIds: ["g1"] }), { id: "d3", groupIds: [] }));
});

test("activeWindows: overlapping windows, latest-ending first, scoped", () => {
  const now = T("2026-12-17T11:00:00Z");
  const short = win({ startsAt: T("2026-12-17T10:00:00Z"), endsAt: T("2026-12-17T11:30:00Z") });
  const long = win({ scope: "GROUPS", groupIds: ["g1"], kind: "RECURRING", cron: "0 10 * * *", durationMinutes: 240 });
  const elsewhere = win({ scope: "DEVICES", deviceIds: ["d2"], startsAt: T("2026-12-17T10:00:00Z"), endsAt: T("2026-12-17T20:00:00Z") });
  const later = win({ startsAt: T("2026-12-17T12:00:00Z"), endsAt: T("2026-12-17T13:00:00Z") });
  const active = activeWindows([short, long, elsewhere, later], dev, now, cron);
  assert.deepEqual(active.map((a) => a.window.id), [long.id, short.id]);
  assert.equal(active[0].occurrence.end.toISOString(), "2026-12-17T14:00:00.000Z");
  assert.ok(inMaintenance([short], dev, now, cron));
  assert.ok(!inMaintenance([later, elsewhere], dev, now, cron));
  assert.deepEqual(activeWindows([short, long, elsewhere], other, now, cron).map((a) => a.window.id), [elsewhere.id, short.id]);
});

test("nextWindowStart: now when open, else the earliest covering start", () => {
  const now = T("2026-12-17T11:00:00Z");
  const a = win({ startsAt: T("2026-12-17T15:00:00Z"), endsAt: T("2026-12-17T16:00:00Z") });
  const b = win({ kind: "RECURRING", cron: "0 13 * * *", durationMinutes: 30 });
  const c = win({ scope: "DEVICES", deviceIds: ["d2"], startsAt: T("2026-12-17T12:00:00Z"), endsAt: T("2026-12-17T16:00:00Z") });
  assert.equal(nextWindowStart([a, b, c], dev, now, cron).toISOString(), "2026-12-17T13:00:00.000Z");
  const open = win({ startsAt: T("2026-12-17T10:00:00Z"), endsAt: T("2026-12-17T12:00:00Z") });
  assert.equal(nextWindowStart([a, open], dev, now, cron).toISOString(), now.toISOString());
  assert.equal(nextWindowStart([c], dev, now, cron), null);
});

test("upcoming occurrences start with the open one", () => {
  const w = win({ kind: "RECURRING", cron: "0 23 * * *", durationMinutes: 120 });
  const up = upcomingOccurrences(w, T("2026-12-18T00:30:00Z"), cron, 3);
  assert.deepEqual(
    up.map((x) => x.start.toISOString()),
    ["2026-12-17T23:00:00.000Z", "2026-12-18T23:00:00.000Z", "2026-12-19T23:00:00.000Z"],
  );
});

test("validation: shapes and caps", () => {
  const now = T("2026-12-17T11:00:00Z");
  const base = { scope: "ALL", groupIds: [], deviceIds: [], cron: null, durationMinutes: null, until: null };
  const ok = (w) => validateWindow({ ...base, ...w }, now);
  assert.deepEqual(ok({ kind: "ONE_OFF", startsAt: now, endsAt: T("2026-12-17T13:00:00Z") }), { ok: true });
  assert.equal(ok({ kind: "ONE_OFF", startsAt: now, endsAt: now }).ok, false);
  assert.equal(ok({ kind: "ONE_OFF", startsAt: T("2026-12-17T08:00:00Z"), endsAt: T("2026-12-17T10:00:00Z") }).ok, false);
  assert.equal(ok({ kind: "ONE_OFF", startsAt: now, endsAt: T("2027-01-17T11:00:00Z") }).ok, false);
  assert.equal(ok({ kind: "RECURRING", startsAt: null, endsAt: null, cron: "0 2 * * *", durationMinutes: 60 }).ok, true);
  assert.equal(ok({ kind: "RECURRING", startsAt: null, endsAt: null, cron: "0 2 * * *", durationMinutes: 2000 }).ok, false);
  assert.equal(ok({ kind: "RECURRING", startsAt: null, endsAt: null, cron: "", durationMinutes: 60 }).ok, false);
  assert.equal(ok({ kind: "RECURRING", startsAt: null, endsAt: null, cron: "0 2 * * *", durationMinutes: 60, until: T("2026-12-01T00:00:00Z") }).ok, false);
  assert.equal(ok({ kind: "ONE_OFF", scope: "GROUPS", startsAt: now, endsAt: T("2026-12-17T13:00:00Z") }).ok, false);
  assert.equal(ok({ kind: "ONE_OFF", scope: "DEVICES", startsAt: now, endsAt: T("2026-12-17T13:00:00Z") }).ok, false);
});

console.log(`\n${passed} passed`);
