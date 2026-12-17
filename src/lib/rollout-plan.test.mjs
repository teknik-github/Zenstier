// Staged agent rollouts: scope, wave planning, success and halt decisions.
//
// Run with: node --experimental-strip-types src/lib/rollout-plan.test.mjs
import assert from "node:assert/strict";
import {
  classifyDevice,
  compareVersions,
  evaluateSentDevice,
  isAtLeast,
  planNextStep,
  resolveCanaryCount,
  shouldHalt,
} from "./rollout-plan.ts";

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

const MIN = 60_000;

// ── Versions ────────────────────────────────────────────────────────────────

test("compareVersions orders by major.minor.patch", () => {
  assert.equal(compareVersions("1.2.3", "1.2.3"), 0);
  assert.equal(compareVersions("v1.10.0", "1.9.9"), 1);
  assert.equal(compareVersions("1.2.3", "2.0.0"), -1);
  assert.equal(compareVersions("1.2.3-rc1", "1.2.3"), 0);
  assert.equal(compareVersions("dev", "1.0.0"), null);
  assert.equal(compareVersions(null, "1.0.0"), null);
});

test("isAtLeast treats newer as on target and unknown as not", () => {
  assert.equal(isAtLeast("1.3.0", "1.2.0"), true);
  assert.equal(isAtLeast("1.2.0", "1.2.0"), true);
  assert.equal(isAtLeast("1.1.9", "1.2.0"), false);
  assert.equal(isAtLeast(null, "1.2.0"), false);
  assert.equal(isAtLeast("dev", "1.2.0"), false);
});

// ── Scope ───────────────────────────────────────────────────────────────────

const targets = { amd64: { version: "1.2.0", sha256: "a".repeat(64) } };

test("classifyDevice includes outdated devices with a release", () => {
  assert.deepEqual(classifyDevice({ arch: "amd64", agentVersion: "1.1.0" }, targets), {
    state: "PENDING",
    targetVersion: "1.2.0",
  });
});

test("classifyDevice skips devices at or above the target", () => {
  assert.equal(classifyDevice({ arch: "amd64", agentVersion: "1.2.0" }, targets).state, "SKIPPED");
  assert.equal(classifyDevice({ arch: "amd64", agentVersion: "2.0.0" }, targets).state, "SKIPPED");
});

test("classifyDevice skips devices with no release, no arch or an unknown version", () => {
  const noRelease = classifyDevice({ arch: "arm64", agentVersion: "1.0.0" }, targets);
  assert.equal(noRelease.state, "SKIPPED");
  assert.match(noRelease.reason, /arm64/);
  assert.equal(classifyDevice({ arch: null, agentVersion: "1.0.0" }, targets).state, "SKIPPED");
  assert.equal(classifyDevice({ arch: "amd64", agentVersion: null }, targets).state, "SKIPPED");
  assert.equal(classifyDevice({ arch: "amd64", agentVersion: "dev" }, targets).state, "SKIPPED");
});

test("resolveCanaryCount clamps counts and rounds percentages up", () => {
  assert.equal(resolveCanaryCount({ count: 3 }, 10), 3);
  assert.equal(resolveCanaryCount({ count: 30 }, 10), 10);
  assert.equal(resolveCanaryCount({ count: 0 }, 10), 1);
  assert.equal(resolveCanaryCount({ percent: 10 }, 25), 3);
  assert.equal(resolveCanaryCount({ percent: 1 }, 5), 1);
  assert.equal(resolveCanaryCount({ percent: 50 }, 0), 0);
});

// ── Halt rule ───────────────────────────────────────────────────────────────

test("any canary failure halts", () => {
  assert.equal(shouldHalt(0, 1, 10, 50), true);
  assert.equal(shouldHalt(0, 0, 10, 0), false);
});

test("a wave halts only above its failure threshold", () => {
  assert.equal(shouldHalt(1, 2, 10, 20), false); // exactly 20%
  assert.equal(shouldHalt(1, 3, 10, 20), true);
  assert.equal(shouldHalt(2, 1, 10, 0), true); // 0% tolerates nothing
  assert.equal(shouldHalt(2, 10, 10, 100), false); // 100% never halts
});

// ── Wave planning ───────────────────────────────────────────────────────────

const strategy = {
  canaryCount: 2,
  waveSize: 3,
  waveIntervalMs: 5 * MIN,
  failureThresholdPercent: 20,
};

function dev(id, position, extra = {}) {
  return { id, position, state: "PENDING", wave: null, online: true, finishedAt: null, ...extra };
}

test("the first step sends the canary to online devices in creation order", () => {
  const devices = [dev("c", 2), dev("a", 0, { online: false }), dev("b", 1), dev("d", 3)];
  assert.deepEqual(planNextStep(strategy, devices, 0), {
    kind: "send",
    wave: 0,
    deviceIds: ["b", "c"],
  });
});

test("waits while any device of the current wave is in flight", () => {
  const devices = [
    dev("a", 0, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("b", 1, { state: "SENT", wave: 0 }),
    dev("c", 2),
  ];
  assert.deepEqual(planNextStep(strategy, devices, 60 * MIN), { kind: "wait", until: null });
});

test("waits for the interval after the wave settles, then sends the next wave", () => {
  const settled = 10 * MIN;
  const devices = [
    dev("a", 0, { state: "SUCCEEDED", wave: 0, finishedAt: settled - MIN }),
    dev("b", 1, { state: "SUCCEEDED", wave: 0, finishedAt: settled }),
    dev("c", 2),
    dev("d", 3),
    dev("e", 4),
    dev("f", 5),
  ];
  assert.deepEqual(planNextStep(strategy, devices, settled + MIN), {
    kind: "wait",
    until: settled + 5 * MIN,
  });
  assert.deepEqual(planNextStep(strategy, devices, settled + 5 * MIN), {
    kind: "send",
    wave: 1,
    deviceIds: ["c", "d", "e"],
  });
});

test("a canary failure halts even before the canary settles", () => {
  const devices = [
    dev("a", 0, { state: "FAILED", wave: 0, finishedAt: 0 }),
    dev("b", 1, { state: "SENT", wave: 0 }),
    dev("c", 2),
  ];
  const step = planNextStep(strategy, devices, MIN);
  assert.equal(step.kind, "halt");
  assert.match(step.reason, /1 of 2 devices in the canary failed/);
});

test("a wave within its threshold continues; above it halts", () => {
  const wave1 = (failed) =>
    ["c", "d", "e", "f", "g"].map((id, i) =>
      dev(id, i + 2, {
        state: i < failed ? "FAILED" : "SUCCEEDED",
        wave: 1,
        finishedAt: 0,
      }),
    );
  const base = [
    dev("a", 0, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("b", 1, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("h", 9),
  ];
  // 1 of 5 is 20%, not above the 20% threshold.
  assert.equal(planNextStep(strategy, [...base, ...wave1(1)], 60 * MIN).kind, "send");
  const halted = planNextStep(strategy, [...base, ...wave1(2)], 60 * MIN);
  assert.equal(halted.kind, "halt");
  assert.match(halted.reason, /2 of 5 devices in wave 1/);
});

test("only the current wave counts toward the threshold", () => {
  const devices = [
    dev("a", 0, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("b", 1, { state: "FAILED", wave: 1, finishedAt: 0 }),
    dev("c", 2, { state: "SUCCEEDED", wave: 1, finishedAt: 0 }),
    dev("d", 3, { state: "SUCCEEDED", wave: 1, finishedAt: 0 }),
    dev("e", 4, { state: "SUCCEEDED", wave: 1, finishedAt: 0 }),
    dev("f", 5, { state: "SUCCEEDED", wave: 1, finishedAt: 0 }),
    dev("g", 6, { state: "SUCCEEDED", wave: 2, finishedAt: 0 }),
    dev("h", 7),
  ];
  assert.deepEqual(planNextStep(strategy, devices, 60 * MIN), {
    kind: "send",
    wave: 3,
    deviceIds: ["h"],
  });
});

test("offline devices join a later wave when they come back", () => {
  const devices = [
    dev("a", 0, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("b", 1, { online: true }),
    dev("c", 2, { online: false }),
  ];
  assert.deepEqual(planNextStep(strategy, devices, 60 * MIN), {
    kind: "send",
    wave: 1,
    deviceIds: ["b"],
  });
});

test("completes when nothing online is left, skipping offline devices", () => {
  const devices = [
    dev("a", 0, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("b", 1, { state: "SKIPPED" }),
    dev("c", 2, { online: false }),
  ];
  assert.deepEqual(planNextStep(strategy, devices, 60 * MIN), { kind: "complete", skip: ["c"] });
  assert.deepEqual(
    planNextStep(strategy, [dev("a", 0, { state: "SUCCEEDED", wave: 0, finishedAt: 0 })], 60 * MIN),
    { kind: "complete", skip: [] },
  );
});

test("a wave whose sends were all skipped does not block the next", () => {
  // Wave 1 was planned but every device turned out current at send time.
  const devices = [
    dev("a", 0, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("b", 1, { state: "SKIPPED" }),
    dev("c", 2),
  ];
  assert.deepEqual(planNextStep(strategy, devices, 60 * MIN), {
    kind: "send",
    wave: 1,
    deviceIds: ["c"],
  });
});

test("a device is never planned twice", () => {
  const devices = [
    dev("a", 0, { state: "SENT", wave: 0 }),
    dev("b", 1, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
  ];
  // Wave in flight: wait, and nothing already sent can be picked again.
  assert.equal(planNextStep(strategy, devices, 0).kind, "wait");
  const done = devices.map((d) => ({ ...d, state: "SUCCEEDED", finishedAt: 0 }));
  assert.deepEqual(planNextStep(strategy, done, 60 * MIN), { kind: "complete", skip: [] });
});

// ── Per-device success ──────────────────────────────────────────────────────

function obs(extra = {}) {
  return {
    commandStatus: "DISPATCHED",
    commandError: null,
    deviceStatus: "ONLINE",
    agentVersion: "1.1.0",
    sessionId: "s1",
    targetVersion: "1.2.0",
    sentAt: 0,
    upgradedAt: null,
    upgradedSessionId: null,
    now: MIN,
    updateTimeoutMs: 10 * MIN,
    soakMs: 5 * MIN,
    ...extra,
  };
}

test("waits while the device still runs the old version within the timeout", () => {
  assert.deepEqual(evaluateSentDevice(obs()), { kind: "wait" });
  assert.deepEqual(evaluateSentDevice(obs({ deviceStatus: "OFFLINE" })), { kind: "wait" });
  assert.deepEqual(evaluateSentDevice(obs({ commandStatus: "SUCCEEDED" })), { kind: "wait" });
});

test("starts the soak when the device is back online on the target", () => {
  assert.deepEqual(evaluateSentDevice(obs({ agentVersion: "1.2.0", sessionId: "s2" })), {
    kind: "upgraded",
    sessionId: "s2",
  });
  // On target but offline is not yet "back".
  assert.deepEqual(
    evaluateSentDevice(obs({ agentVersion: "1.2.0", deviceStatus: "OFFLINE" })),
    { kind: "wait" },
  );
});

test("with no soak period, being back on target is success", () => {
  assert.deepEqual(evaluateSentDevice(obs({ agentVersion: "1.2.0", soakMs: 0 })), {
    kind: "succeeded",
  });
});

test("a refused or failed update command fails the device", () => {
  const d = evaluateSentDevice(obs({ commandStatus: "FAILED", commandError: "bad signature" }));
  assert.equal(d.kind, "failed");
  assert.match(d.error, /bad signature/);
  assert.equal(evaluateSentDevice(obs({ commandStatus: "TIMEOUT" })).kind, "failed");
});

test("a lost result does not fail a device that did come back on target", () => {
  const d = evaluateSentDevice(obs({ commandStatus: "TIMEOUT", agentVersion: "1.2.0" }));
  assert.equal(d.kind, "upgraded");
});

test("not back on target within the timeout fails the device", () => {
  const offline = evaluateSentDevice(obs({ deviceStatus: "OFFLINE", now: 10 * MIN }));
  assert.equal(offline.kind, "failed");
  assert.match(offline.error, /has not reconnected/);
  const old = evaluateSentDevice(obs({ commandStatus: "SUCCEEDED", now: 11 * MIN }));
  assert.equal(old.kind, "failed");
  assert.match(old.error, /still reports 1\.1\.0/);
});

test("succeeds after staying online in the same process for the soak period", () => {
  const soaking = { agentVersion: "1.2.0", upgradedAt: 2 * MIN, upgradedSessionId: "s2", sessionId: "s2" };
  assert.deepEqual(evaluateSentDevice(obs({ ...soaking, now: 6 * MIN })), { kind: "wait" });
  assert.deepEqual(evaluateSentDevice(obs({ ...soaking, now: 7 * MIN })), { kind: "succeeded" });
});

test("going offline, restarting or reverting during the soak fails the device", () => {
  const soaking = { agentVersion: "1.2.0", upgradedAt: 2 * MIN, upgradedSessionId: "s2", sessionId: "s2", now: 3 * MIN };
  assert.match(evaluateSentDevice(obs({ ...soaking, deviceStatus: "OFFLINE" })).error, /offline/);
  assert.match(evaluateSentDevice(obs({ ...soaking, sessionId: "s3" })).error, /restarted/);
  assert.match(evaluateSentDevice(obs({ ...soaking, agentVersion: "1.1.0" })).error, /Reverted/);
  // An agent that reports no session id cannot be fenced; the soak still runs.
  assert.deepEqual(evaluateSentDevice(obs({ ...soaking, sessionId: null })), { kind: "wait" });
});

test("an automatic rollback reported by the agent fails the device at once, with its reason", () => {
  const rollback = { fromVersion: "1.1.0", reason: "1.2.0 restarted 3 times without confirming" };
  // Before the timeout, and whatever the command row says.
  const early = evaluateSentDevice(obs({ commandStatus: "SUCCEEDED", rollback }));
  assert.equal(early.kind, "failed");
  assert.match(early.error, /Rolled back automatically to 1\.1\.0: 1\.2\.0 restarted 3 times/);
  // Also during the soak.
  const soaking = { agentVersion: "1.2.0", upgradedAt: 2 * MIN, upgradedSessionId: "s2", sessionId: "s2", now: 3 * MIN };
  assert.equal(evaluateSentDevice(obs({ ...soaking, rollback })).kind, "failed");
  assert.deepEqual(evaluateSentDevice(obs({ rollback: null })), { kind: "wait" });
});

test("devices held outside their maintenance window are neither sent to nor skipped", () => {
  const devices = [dev("a", 0, { held: true }), dev("b", 1), dev("c", 2, { held: true }), dev("d", 3, { online: false })];
  // Only b is online and inside a window.
  assert.deepEqual(planNextStep(strategy, devices, 0), { kind: "send", wave: 0, deviceIds: ["b"] });
  // Nothing ready but online held devices remain: wait, do not complete.
  const later = [
    dev("a", 0, { held: true }),
    dev("b", 1, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("d", 3, { online: false }),
  ];
  assert.deepEqual(planNextStep(strategy, later, 60 * MIN), { kind: "wait", until: null, held: true });
  // Its window opens: it is sent to in the next wave.
  later[0] = dev("a", 0);
  assert.deepEqual(planNextStep(strategy, later, 60 * MIN), { kind: "send", wave: 1, deviceIds: ["a"] });
  // Only offline devices left (held or not): skipped as before.
  const offline = [
    dev("b", 1, { state: "SUCCEEDED", wave: 0, finishedAt: 0 }),
    dev("e", 4, { online: false, held: true }),
  ];
  assert.deepEqual(planNextStep(strategy, offline, 60 * MIN), { kind: "complete", skip: ["e"] });
});

console.log(`${passed} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
