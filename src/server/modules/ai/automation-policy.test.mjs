// Unattended AI runs: firing dedupe, cooldowns, concurrency, run-as identity,
// task due computation and notification text.
//
// Run with: node --experimental-strip-types src/server/modules/ai/automation-policy.test.mjs
import assert from "node:assert";
import { CronExpressionParser } from "cron-parser";
import {
  AI_NOTICE,
  formatAiNotification,
  isAbandoned,
  planTaskRun,
  queueDecision,
  runAsDecision,
  sanitiseForChannel,
  shouldPauseTask,
  startDecision,
} from "./automation-policy.ts";

let failures = 0;
function check(name, fn) {
  try {
    fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures++;
    console.log(`FAIL ${name}\n     ${err.message}`);
  }
}

const now = new Date("2026-12-16T12:00:00Z");
const min = 60_000;
const base = {
  enabled: true,
  aiConfigured: true,
  alreadyQueued: false,
  lastForDeviceAt: null,
  lastForRuleAt: null,
  pendingForTeam: 0,
  now,
  cooldownMs: 30 * min,
  maxPendingPerTeam: 5,
};

check("a fresh firing on an opted-in rule is queued", () => {
  assert.deepEqual(queueDecision(base), { queue: true });
});

check("opted-out rules and repeat evaluations of one firing leave no trace", () => {
  assert.deepEqual(queueDecision({ ...base, enabled: false }).record, false);
  const dup = queueDecision({ ...base, alreadyQueued: true });
  assert.equal(dup.queue, false);
  assert.equal(dup.record, false);
});

check("per-device and per-rule cooldowns skip with a recorded reason", () => {
  const dev = queueDecision({ ...base, lastForDeviceAt: new Date(now.getTime() - 10 * min) });
  assert.equal(dev.queue, false);
  assert.equal(dev.record, true);
  assert.match(dev.reason, /device/);
  const rule = queueDecision({ ...base, lastForRuleAt: new Date(now.getTime() - 29 * min) });
  assert.equal(rule.queue, false);
  assert.match(rule.reason, /rule/);
  // Exactly past the cooldown is allowed again.
  assert.equal(queueDecision({ ...base, lastForDeviceAt: new Date(now.getTime() - 30 * min) }).queue, true);
});

check("a storm is bounded by the per-team queue", () => {
  const full = queueDecision({ ...base, pendingForTeam: 5 });
  assert.equal(full.queue, false);
  assert.equal(full.record, true);
  assert.equal(queueDecision({ ...base, pendingForTeam: 4 }).queue, true);
});

check("no provider: recorded skip, never queued", () => {
  const d = queueDecision({ ...base, aiConfigured: false });
  assert.equal(d.queue, false);
  assert.equal(d.record, true);
});

check("start waits for a slot and expires stale work", () => {
  const q = { inFlight: 0, maxInFlight: 2, queuedAt: new Date(now.getTime() - min), now, maxQueueAgeMs: 15 * min };
  assert.equal(startDecision(q), "start");
  assert.equal(startDecision({ ...q, inFlight: 2 }), "wait");
  assert.equal(startDecision({ ...q, queuedAt: new Date(now.getTime() - 16 * min) }), "expire");
  // Expiry wins even with free slots.
  assert.equal(startDecision({ ...q, inFlight: 5, queuedAt: new Date(now.getTime() - 16 * min) }), "expire");
});

check("abandoned runs are only those past the turn deadline", () => {
  assert.equal(isAbandoned(new Date(now.getTime() - 2 * min), now, 120_000), false);
  assert.equal(isAbandoned(new Date(now.getTime() - 4 * min), now, 120_000), true);
  assert.equal(isAbandoned(null, now, 120_000), true);
});

check("run-as identity is re-checked: gone or without ai:use is refused", () => {
  assert.deepEqual(runAsDecision("u1", { permissions: ["device:read", "ai:use"] }), { ok: true });
  assert.equal(runAsDecision("u1", null).reason, "left_team");
  assert.equal(runAsDecision("u1", { permissions: ["device:read"] }).reason, "lacks_ai_use");
  assert.equal(runAsDecision(null, { permissions: ["ai:use"] }).reason, "no_run_as");
});

check("only identity failures pause a task; transient ones do not", () => {
  assert.equal(shouldPauseTask("left_team"), true);
  assert.equal(shouldPauseTask("lacks_ai_use"), true);
  assert.equal(shouldPauseTask("forbidden"), true);
  for (const r of ["rate_limited", "quota_exceeded", "error", "not_configured"]) assert.equal(shouldPauseTask(r), false, r);
});

const nextRun = (cron, after) => CronExpressionParser.parse(cron, { tz: "UTC", currentDate: after }).next().toDate();

check("a task is due at its slot and moves to the next slot after now", () => {
  const task = { status: "ACTIVE", nextRunAt: new Date("2026-12-16T12:00:00Z"), manualRunRequestedAt: null, cron: "0 * * * *" };
  const plan = planTaskRun(task, now, nextRun);
  assert.equal(plan.run, true);
  assert.equal(plan.trigger, "schedule");
  assert.equal(plan.nextRunAt.toISOString(), "2026-12-16T13:00:00.000Z");
  assert.equal(planTaskRun({ ...task, nextRunAt: new Date("2026-12-16T12:00:01Z") }, now, nextRun).run, false);
});

check("missed windows are not replayed", () => {
  // Worker down since yesterday: one run now, next slot computed from now.
  const task = { status: "ACTIVE", nextRunAt: new Date("2026-12-15T09:00:00Z"), manualRunRequestedAt: null, cron: "*/5 * * * *" };
  const plan = planTaskRun(task, now, nextRun);
  assert.equal(plan.run, true);
  assert.equal(plan.nextRunAt.toISOString(), "2026-12-16T12:05:00.000Z");
});

check("paused tasks do not run on schedule, but Run now still works and keeps the schedule", () => {
  const paused = { status: "PAUSED", nextRunAt: null, manualRunRequestedAt: null, cron: "0 * * * *" };
  assert.equal(planTaskRun(paused, now, nextRun).run, false);
  const manual = planTaskRun({ ...paused, manualRunRequestedAt: now }, now, nextRun);
  assert.equal(manual.run, true);
  assert.equal(manual.trigger, "manual");
  assert.equal(manual.nextRunAt, null);
  const active = { status: "ACTIVE", nextRunAt: new Date("2026-12-16T15:00:00Z"), manualRunRequestedAt: now, cron: "0 * * * *" };
  assert.equal(planTaskRun(active, now, nextRun).nextRunAt.toISOString(), "2026-12-16T15:00:00.000Z");
});

check("channel text defuses mass mentions and is bounded", () => {
  const s = sanitiseForChannel("hi @everyone <!channel> <@U123> @here", 1000);
  assert.ok(!/@everyone|<!channel>|<@U123>|(^|\s)@here/.test(s), s);
  assert.equal(sanitiseForChannel("x".repeat(50), 10).length, 10);
});

check("notifications are labelled as AI output and list proposals as not run", () => {
  const text = formatAiNotification({
    heading: 'AI diagnosis for "disk" on web-01',
    body: "Disk is full because of /var/log. @everyone",
    proposals: ["du -sh /var/log/*", "journalctl --vacuum-size=200M"],
    link: "https://z.example/dashboard/alerts#investigation-1",
  });
  assert.ok(text.includes(AI_NOTICE));
  assert.match(text, /not run/);
  assert.match(text, /1\. du -sh/);
  assert.ok(!text.includes("@everyone"));
  const long = formatAiNotification({ heading: "h", body: "y".repeat(10_000), proposals: [], limit: 3500 });
  assert.ok(long.length <= 3500, String(long.length));
});

if (failures) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("\nall passed");
