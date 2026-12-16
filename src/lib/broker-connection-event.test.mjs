// Broker connection events (zenstier-ip-policy plugin) and the address rules
// applied to them.
//
// Run with: node --experimental-strip-types src/lib/broker-connection-event.test.mjs
import assert from "node:assert/strict";
import {
  parseBrokerPolicies,
  parseConnectionEvent,
  parseLiveConnections,
  sameCidrs,
} from "./broker-connection-event.ts";
import { ipMatchesAny, normalizeIp, parseCidrList } from "./ip.ts";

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

const NOW = new Date("2026-12-16T12:00:00Z");
const ts = NOW.getTime() / 1000;
const ev = (o) => JSON.stringify({ v: 1, ts, ...o });

test("connect event", () => {
  const e = parseConnectionEvent(
    ev({ event: "connect", username: "dev-abc", clientid: "dev-abc", address: "198.51.100.7", listenerPort: 8883 }),
    NOW,
  );
  assert.equal(e.kind, "connect");
  assert.equal(e.username, "dev-abc");
  assert.equal(e.clientId, "dev-abc");
  assert.equal(e.address, "198.51.100.7");
  assert.equal(e.listenerPort, 8883);
  assert.equal(e.reason, null);
  assert.equal(e.at.getTime(), NOW.getTime());
});

test("blocked and kicked events carry a reason", () => {
  const b = parseConnectionEvent(ev({ event: "blocked", username: "d", address: "203.0.113.9", reason: "not_listed" }), NOW);
  assert.equal(b.kind, "blocked");
  assert.equal(b.reason, "not_listed");
  const k = parseConnectionEvent(ev({ event: "kicked", username: "d", address: "203.0.113.9", reason: "policy_changed" }), NOW);
  assert.equal(k.kind, "kicked");
});

test("Uint8Array payloads", () => {
  const e = parseConnectionEvent(new TextEncoder().encode(ev({ event: "connect", username: "d", address: "::1" })), NOW);
  assert.equal(e.address, "::1");
});

test("a null address is kept as null, not dropped", () => {
  const e = parseConnectionEvent(ev({ event: "blocked", username: "d", address: null }), NOW);
  assert.equal(e.address, null);
});

test("rejects malformed or unknown events", () => {
  assert.equal(parseConnectionEvent("not json", NOW), null);
  assert.equal(parseConnectionEvent("[]", NOW), null);
  assert.equal(parseConnectionEvent("null", NOW), null);
  assert.equal(parseConnectionEvent(JSON.stringify({ v: 2, event: "connect", username: "d" }), NOW), null);
  assert.equal(parseConnectionEvent(ev({ event: "subscribe", username: "d" }), NOW), null);
  assert.equal(parseConnectionEvent(ev({ event: "connect" }), NOW), null);
  assert.equal(parseConnectionEvent(ev({ event: "connect", username: "" }), NOW), null);
  assert.equal(parseConnectionEvent(ev({ event: "connect", username: 7 }), NOW), null);
  assert.equal(parseConnectionEvent(ev({ event: "connect", username: "x".repeat(300) }), NOW), null);
});

test("bad ports and absurd broker clocks are ignored", () => {
  const e = parseConnectionEvent(ev({ event: "connect", username: "d", listenerPort: 70000, ts: ts - 3600 }), NOW);
  assert.equal(e.listenerPort, null);
  assert.equal(e.at.getTime(), NOW.getTime());
  const near = parseConnectionEvent(ev({ event: "connect", username: "d", ts: ts - 30 }), NOW);
  assert.equal(near.at.getTime(), NOW.getTime() - 30_000);
});

test("addresses the broker writes normalise to what allowlists hold", () => {
  // Dual-stack listeners report IPv4 clients as IPv4-mapped IPv6.
  assert.equal(normalizeIp("::ffff:198.51.100.7"), "198.51.100.7");
  assert.equal(normalizeIp("2001:DB8:0:0:0:0:0:1"), "2001:db8::1");
  assert.equal(normalizeIp("fe80::1%eth0"), "fe80::1");
  const { entries } = parseCidrList("198.51.100.0/24\n2001:db8::/32");
  assert.ok(ipMatchesAny(normalizeIp("::ffff:198.51.100.7"), entries));
  assert.ok(ipMatchesAny(normalizeIp("2001:db8::abcd"), entries));
  assert.ok(!ipMatchesAny(normalizeIp("203.0.113.1"), entries));
  assert.ok(!ipMatchesAny(null, entries));
});

test("listConnections answer", () => {
  const list = parseLiveConnections({
    connections: [
      { username: "a", clientid: "a", address: "192.0.2.1" },
      { username: "b", clientid: "b", address: null },
      { clientid: "no-user" },
      "junk",
    ],
  });
  assert.deepEqual(list, [
    { username: "a", clientId: "a", address: "192.0.2.1" },
    { username: "b", clientId: "b", address: null },
  ]);
  assert.deepEqual(parseLiveConnections(null), []);
  assert.deepEqual(parseLiveConnections({ connections: "x" }), []);
});

test("listPolicies answer", () => {
  assert.deepEqual(parseBrokerPolicies({ policies: [{ username: "a", cidrs: ["192.0.2.0/24", 5] }, { username: "b" }] }), [
    { username: "a", cidrs: ["192.0.2.0/24"] },
  ]);
  assert.equal(parseBrokerPolicies({}), null);
  assert.equal(parseBrokerPolicies(undefined), null);
});

test("sameCidrs ignores order only", () => {
  assert.ok(sameCidrs(["a", "b"], ["b", "a"]));
  assert.ok(!sameCidrs(["a"], ["a", "b"]));
  assert.ok(!sameCidrs(["a", "b"], ["a", "c"]));
  assert.ok(sameCidrs([], []));
});

console.log(`${passed} passed, ${failures} failed`);
if (failures) process.exit(1);
