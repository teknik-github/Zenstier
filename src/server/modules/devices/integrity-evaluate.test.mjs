// Agent integrity evaluation.
//
// Run with: node --experimental-strip-types src/server/modules/devices/integrity-evaluate.test.mjs
import assert from "node:assert";
import { evaluateIntegrity, snapshotFromReport } from "./integrity-evaluate.ts";

const NOW = new Date("2026-12-16T12:00:00Z");
const H = (c) => c.repeat(64);
const PIN_A = "A".repeat(43) + "=";
const PIN_B = "B".repeat(43) + "=";
const PIN_C = "C".repeat(43) + "=";

function report(o = {}) {
  return {
    version: "1.2.0",
    arch: "amd64",
    binary_sha256: H("a"),
    units: [{ path: "/etc/systemd/system/zenstier.service", sha256: H("u") }],
    config_sha256: H("c"),
    config_mode: "0600",
    config_uid: 0,
    config_gid: 0,
    tls_pins: {
      broker: { id: "pins-1", pins: [PIN_A], pending: [] },
      server: { id: "pins-1", pins: [], pending: [] },
    },
    ...o,
  };
}

const snap = (o) => snapshotFromReport(report(o), null);

function run(previous, observedReport, o = {}) {
  return evaluateIntegrity({
    previous,
    observed: snapshotFromReport(observedReport, null),
    arch: "amd64",
    releaseHashes: [],
    rollbackRestoredPrevious: false,
    desiredPins: null,
    now: NOW,
    ...o,
  });
}

const ok = (baseline, extra = {}) => ({
  state: "OK",
  baseline,
  reasons: [],
  expectedBinary: null,
  previousBinary: null,
  ...extra,
});

let failures = 0;
let total = 0;
function check(name, cond, detail = "") {
  total++;
  if (!cond) failures++;
  console.log(`  ${cond ? "✓" : "✗"} ${name}${!cond && detail ? `: ${detail}` : ""}`);
}

console.log("first report");
{
  const r = run(null, report());
  check("baselines an unsigned build", r.state === "OK" && r.baselineChanged && r.binaryVerdict === "unsigned");
  const signed = run(null, report(), { releaseHashes: [H("a")] });
  check("signed release verified", signed.state === "OK" && signed.binaryVerdict === "release");
  const forged = run(null, report(), { releaseHashes: [H("f")] });
  check("binary differing from its signed release is suspected at once", forged.state === "SUSPECTED" && forged.binaryVerdict === "mismatch", JSON.stringify(forged.reasons));
  const owner = run(null, report({ config_uid: 1000 }));
  check("config not owned by root is suspected", owner.state === "SUSPECTED" && owner.reasons[0].includes("uid 1000"));
}

console.log("binary");
{
  const base = snap();
  const swapped = run(ok(base), report({ binary_sha256: H("b"), version: "1.3.0" }));
  check("change outside an update is suspected", swapped.state === "SUSPECTED" && swapped.becameSuspected && swapped.reasons[0].includes("outside an agent update"));
  check("suspicious binary is not baselined", swapped.baseline.binarySha256 === H("a"));

  const expected = { sha256: H("b"), version: "1.3.0", at: NOW.toISOString() };
  const updated = run(ok(base, { expectedBinary: expected }), report({ binary_sha256: H("b"), version: "1.3.0" }));
  check("official update accepted", updated.state === "OK" && updated.baseline.binarySha256 === H("b") && updated.baseline.agentVersion === "1.3.0");
  check("update clears the expectation", updated.expectedBinary === null);
  check("update remembers the replaced binary", updated.previousBinary?.sha256 === H("a"));

  const after = updated.baseline;
  const prev = updated.previousBinary;
  const rolled = run(ok(after, { previousBinary: prev }), report(), { rollbackRestoredPrevious: true });
  check("automatic rollback to the replaced binary accepted", rolled.state === "OK" && rolled.baseline.binarySha256 === H("a"));
  const unreported = run(ok(after, { previousBinary: prev }), report(), { rollbackRestoredPrevious: false });
  check("downgrade without a reported rollback is suspected", unreported.state === "SUSPECTED");
}

console.log("units and config");
{
  const base = snap();
  const edited = run(ok(base), report({ units: [{ path: "/etc/systemd/system/zenstier.service", sha256: H("x") }] }));
  check("unit edit suspected", edited.state === "SUSPECTED" && edited.reasons.includes("Unit file changed: /etc/systemd/system/zenstier.service"));
  const dropin = run(ok(base), report({ units: [...report().units, { path: "/etc/systemd/system/zenstier.service.d/override.conf", sha256: H("d") }] }));
  check("new drop-in suspected", dropin.reasons.some((r) => r.startsWith("Unit file added")));
  const config = run(ok(base), report({ config_sha256: H("d") }));
  check("config change suspected", config.state === "SUSPECTED" && config.reasons[0].includes("configuration changed"));
  const mode = run(ok(base), report({ config_mode: "0644" }));
  check("config mode change suspected", mode.reasons.some((r) => r.includes("mode changed")) && mode.reasons.some((r) => r.includes("readable by group")));
  const missing = run(ok(base), report({ config_sha256: undefined, errors: { config: "hash CA file: no such file" } }));
  check("config that can no longer be hashed is suspected", missing.state === "SUSPECTED");
  const same = run(ok(base), report());
  check("identical report stays OK", same.state === "OK" && !same.baselineChanged && same.reasons.length === 0);
}

console.log("pins");
{
  const base = snap();
  const desired = { broker: [PIN_A, PIN_B].sort(), server: [] };
  const pending = run(ok(base), report({ tls_pins: { broker: { id: "pins-1", pins: [PIN_A], pending: [{ id: "pins-2", pins: [PIN_B, PIN_A] }] }, server: { id: "pins-2", pins: [], pending: [] } } }), { desiredPins: desired });
  check("server-pushed set pending is accepted", pending.state === "OK" && pending.baselineChanged, JSON.stringify(pending.reasons));
  const promoted = run(ok(pending.baseline), report({ tls_pins: { broker: { id: "pins-2", pins: [PIN_A, PIN_B], pending: [] }, server: { id: "pins-2", pins: [], pending: [] } } }), { desiredPins: desired });
  check("promotion of the pushed set accepted", promoted.state === "OK", JSON.stringify(promoted.reasons));

  // The configured set moved on (B then C) before the agent promoted B.
  const both = run(ok(pending.baseline), report({ tls_pins: { broker: { id: "pins-2", pins: [PIN_A, PIN_B], pending: [{ id: "pins-3", pins: [PIN_C] }] }, server: { id: "pins-3", pins: [], pending: [] } } }), { desiredPins: { broker: [PIN_C], server: [] } });
  check("promoting an earlier pushed set while a newer one is pending is accepted", both.state === "OK", JSON.stringify(both.reasons));

  const forged = run(ok(base), report({ tls_pins: { broker: { id: "pins-1", pins: [PIN_A], pending: [{ id: "pins-1", pins: [PIN_C] }] }, server: { id: "pins-1", pins: [], pending: [] } } }), { desiredPins: desired });
  check("pending set nobody pushed is suspected", forged.state === "SUSPECTED" && forged.reasons[0].includes("broker TLS pins"));
  const unpinned = run(ok(base), report({ tls_pins: { broker: { id: "pins-1", pins: [], pending: [] }, server: { id: "pins-1", pins: [], pending: [] } } }), { desiredPins: desired });
  check("removing broker pins by hand is suspected", unpinned.state === "SUSPECTED");
}

console.log("state");
{
  const base = snap();
  const suspected = { ...ok(base), state: "SUSPECTED", reasons: ["Unit file changed: x"] };
  const reverted = run(suspected, report());
  check("stays suspected until acknowledged, even if reverted", reverted.state === "SUSPECTED" && reverted.reasons.includes("Unit file changed: x"));
  check("no new reasons when nothing new happened", reverted.newReasons.length === 0 && !reverted.becameSuspected);
  const more = run(suspected, report({ config_sha256: H("e") }));
  check("new reasons are added and reported once", more.newReasons.length === 1 && more.reasons.length === 2);
}

console.log(`\n${total - failures}/${total} passed`);
assert.strictEqual(failures, 0, `${failures} case(s) failed`);
