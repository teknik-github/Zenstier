// Compliance evaluation and version ordering.
//
// Run with: node --experimental-strip-types src/server/modules/compliance/evaluate.test.mjs
import assert from "node:assert";
import { compareDebian, compareRpm, evaluate, isLoopback } from "./evaluate.ts";

const NOW = new Date("2026-12-11T12:00:00Z");

function facts(overrides = {}) {
  return {
    packageManager: "dpkg",
    packagesTotal: 3,
    packages: [
      { name: "openssh-server", version: "1:9.6p1-3ubuntu13.5" },
      { name: "openssl", version: "3.0.13-0ubuntu3.4" },
      { name: "nginx", version: "1.24.0-2ubuntu7" },
    ],
    updates: [],
    services: [
      { name: "ssh", active: "active", sub: "running" },
      { name: "nginx", active: "inactive", sub: "dead" },
      { name: "cron", active: "activating", sub: "start" },
    ],
    listeners: [
      { proto: "tcp", address: "0.0.0.0", port: 22, process: "sshd" },
      { proto: "tcp", address: "127.0.0.1", port: 5432, process: "postgres" },
      { proto: "tcp", address: "::1", port: 6379 },
      { proto: "udp", address: "127.0.0.53", port: 53 },
      { proto: "tcp", address: "::", port: 80, process: "nginx" },
    ],
    errors: null,
    truncated: false,
    collectedAt: new Date("2026-12-11T10:00:00Z"),
    ...overrides,
  };
}

let failures = 0;
let total = 0;
function check(name, got, expected, detailIncludes) {
  total++;
  let ok = got.status === expected;
  if (ok && detailIncludes) ok = got.detail.includes(detailIncludes);
  if (!ok) failures++;
  console.log(`  ${ok ? "✓" : "✗"} ${name}: ${got.status} (${got.detail})`);
}

console.log("ports");
check("ssh listening fails", evaluate({ type: "port_closed", proto: "tcp", port: 22, publicOnly: false }, facts(), NOW), "FAIL", "sshd");
check("telnet closed passes", evaluate({ type: "port_closed", proto: "tcp", port: 23, publicOnly: false }, facts(), NOW), "PASS");
check("loopback postgres fails without publicOnly", evaluate({ type: "port_closed", proto: "tcp", port: 5432, publicOnly: false }, facts(), NOW), "FAIL");
check("loopback postgres passes with publicOnly", evaluate({ type: "port_closed", proto: "tcp", port: 5432, publicOnly: true }, facts(), NOW), "PASS");
check("::1 redis passes with publicOnly", evaluate({ type: "port_closed", proto: "tcp", port: 6379, publicOnly: true }, facts(), NOW), "PASS");
check(":: is not loopback", evaluate({ type: "port_closed", proto: "tcp", port: 80, publicOnly: true }, facts(), NOW), "FAIL", "[::]:80");
check("udp proto filter", evaluate({ type: "port_closed", proto: "tcp", port: 53, publicOnly: false }, facts(), NOW), "PASS");
check("any proto", evaluate({ type: "port_closed", proto: "any", port: 53, publicOnly: false }, facts(), NOW), "FAIL");
check("tcp6 proto counts as tcp", evaluate({ type: "port_closed", proto: "tcp", port: 8080, publicOnly: false }, facts({ listeners: [{ proto: "tcp6", address: "::", port: 8080 }] }), NOW), "FAIL");
check("listener error is unknown", evaluate({ type: "port_closed", proto: "tcp", port: 23, publicOnly: false }, facts({ listeners: [], errors: { listeners: "ss failed" } }), NOW), "UNKNOWN", "ss failed");
check("a hit still fails despite truncation", evaluate({ type: "port_closed", proto: "tcp", port: 22, publicOnly: false }, facts({ packages: [], services: [], updates: [], truncated: true }), NOW), "FAIL");
check("absence under listener truncation is unknown", evaluate({ type: "port_closed", proto: "tcp", port: 23, publicOnly: false }, facts({ packages: [], services: [], updates: [], truncated: true }), NOW), "UNKNOWN");
check("absence when only packages were trimmed passes", evaluate({ type: "port_closed", proto: "tcp", port: 23, publicOnly: false }, facts({ packages: [{ name: "a", version: "1" }], packagesTotal: 900, truncated: true }), NOW), "PASS");

console.log("services");
check("ssh active passes", evaluate({ type: "service", service: "ssh", expect: "active" }, facts(), NOW), "PASS");
check("nginx active fails when dead", evaluate({ type: "service", service: "nginx", expect: "active" }, facts(), NOW), "FAIL", "inactive (dead)");
check("nginx inactive passes", evaluate({ type: "service", service: "nginx", expect: "inactive" }, facts(), NOW), "PASS");
check("activating counts as running", evaluate({ type: "service", service: "cron", expect: "inactive" }, facts(), NOW), "FAIL");
check("missing unit fails 'active'", evaluate({ type: "service", service: "auditd", expect: "active" }, facts(), NOW), "FAIL", "not loaded");
check("missing unit passes 'inactive'", evaluate({ type: "service", service: "telnetd", expect: "inactive" }, facts(), NOW), "PASS");
check("no systemd is unknown", evaluate({ type: "service", service: "ssh", expect: "active" }, facts({ services: [], errors: { services: "systemctl not found" } }), NOW), "UNKNOWN", "systemctl");
check("missing unit after service trimming is unknown", evaluate({ type: "service", service: "auditd", expect: "active" }, facts({ packages: [], truncated: true }), NOW), "UNKNOWN");

console.log("packages");
check("installed passes", evaluate({ type: "package", package: "openssl", expect: "installed" }, facts(), NOW), "PASS");
check("not installed fails", evaluate({ type: "package", package: "auditd", expect: "installed" }, facts(), NOW), "FAIL");
check("absent passes", evaluate({ type: "package", package: "telnetd", expect: "absent" }, facts(), NOW), "PASS");
check("present fails 'absent'", evaluate({ type: "package", package: "nginx", expect: "absent" }, facts(), NOW), "FAIL", "1.24.0");
check("min version satisfied", evaluate({ type: "package", package: "openssl", expect: "installed", minVersion: "3.0.13-0ubuntu3.2" }, facts(), NOW), "PASS");
check("min version not met", evaluate({ type: "package", package: "openssl", expect: "installed", minVersion: "3.0.13-0ubuntu3.5" }, facts(), NOW), "FAIL");
check("min version with epoch", evaluate({ type: "package", package: "openssh-server", expect: "installed", minVersion: "9.9" }, facts(), NOW), "PASS");
check("apk cannot compare", evaluate({ type: "package", package: "openssl", expect: "installed", minVersion: "3.1" }, facts({ packageManager: "apk" }), NOW), "UNKNOWN");
check("absence with trimmed packages is unknown", evaluate({ type: "package", package: "telnetd", expect: "absent" }, facts({ packagesTotal: 2000, truncated: true }), NOW), "UNKNOWN");
check("presence with trimmed packages still fails", evaluate({ type: "package", package: "nginx", expect: "absent" }, facts({ packagesTotal: 2000, truncated: true }), NOW), "FAIL");
check("rpm multiple versions: any one suffices", evaluate({ type: "package", package: "kernel", expect: "installed", minVersion: "5.14.0-427" }, facts({ packageManager: "rpm", packages: [{ name: "kernel", version: "5.14.0-362.el9" }, { name: "kernel", version: "5.14.0-427.13.1.el9_4" }] }), NOW), "PASS");

console.log("security updates");
check("none pending passes", evaluate({ type: "no_security_updates" }, facts(), NOW), "PASS");
check("only regular updates passes", evaluate({ type: "no_security_updates" }, facts({ updates: [{ name: "vim", security: false }] }), NOW), "PASS", "1 other update");
check("security pending fails", evaluate({ type: "no_security_updates" }, facts({ updates: [{ name: "openssl", security: true }, { name: "libssl3", security: true }, { name: "vim" }] }), NOW), "FAIL", "2 security updates");
check("apk is unknown", evaluate({ type: "no_security_updates" }, facts({ packageManager: "apk" }), NOW), "UNKNOWN");
check("updates error is unknown", evaluate({ type: "no_security_updates" }, facts({ errors: { updates: "apt not found" } }), NOW), "UNKNOWN");
check("emptied updates under truncation is unknown", evaluate({ type: "no_security_updates" }, facts({ packages: [], services: [], updates: [], truncated: true }), NOW), "UNKNOWN");

console.log("freshness and missing inventory");
check("fresh passes", evaluate({ type: "facts_fresh", maxAgeHours: 6 }, facts(), NOW), "PASS");
check("stale fails", evaluate({ type: "facts_fresh", maxAgeHours: 1 }, facts(), NOW), "FAIL", "2h");
check("never collected fails freshness", evaluate({ type: "facts_fresh", maxAgeHours: 24 }, null, NOW), "FAIL");
check("never collected is unknown otherwise", evaluate({ type: "port_closed", proto: "tcp", port: 23, publicOnly: false }, null, NOW), "UNKNOWN");
check("row without collectedAt is unknown", evaluate({ type: "no_security_updates" }, facts({ collectedAt: null }), NOW), "UNKNOWN");

console.log("loopback");
for (const [addr, expected] of [["127.0.0.1", true], ["127.0.0.53", true], ["::1", true], ["::ffff:127.0.0.1", true], ["0.0.0.0", false], ["::", false], ["*", false], ["10.0.0.1", false]]) {
  total++;
  const ok = isLoopback(addr) === expected;
  if (!ok) failures++;
  console.log(`  ${ok ? "✓" : "✗"} ${addr} → ${isLoopback(addr)}`);
}

// Pairs from dpkg's own test suite (lib/dpkg/t/t-version.c) and rpm's
// rpmvercmp tests (tests/rpmvercmp.at).
console.log("dpkg ordering");
for (const [a, b, expected] of [
  ["1.0", "1.0", 0],
  ["1.0", "1.1", -1],
  ["1:0.1", "2.0", 1],
  ["1.0~rc1", "1.0", -1],
  ["1.0~rc1", "1.0~rc2", -1],
  ["1.0~~", "1.0~", -1],
  ["1.0-1", "1.0", 1],
  ["1.0a", "1.0", 1],
  ["1.0.", "1.0", 1],
  ["1.0+", "1.0a", 1],
  ["1.10", "1.9", 1],
  ["1.001", "1.1", 0],
  ["3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.10", -1],
  ["2.36.1-8+deb11u1", "2.36.1-8", 1],
]) {
  total++;
  const got = compareDebian(a, b);
  const ok = got === expected;
  if (!ok) failures++;
  console.log(`  ${ok ? "✓" : "✗"} ${a} vs ${b}: expected ${expected} got ${got}`);
}

console.log("rpm ordering");
for (const [a, b, expected] of [
  ["1.0", "1.0", 0],
  ["1.0", "2.0", -1],
  ["2.0.1", "2.0", 1],
  ["2.0a", "2.0", 1],
  ["5.5p1", "5.5p2", -1],
  ["5.5p10", "5.5p1", 1],
  ["10xyz", "10.1xyz", -1],
  ["xyz10", "xyz10.1", -1],
  ["1.0", "1.0a", -1],
  ["2a", "2.0", -1],
  ["1.0~rc1", "1.0", -1],
  ["1.0~rc1", "1.0~rc2", -1],
  ["1.0^", "1.0", 1],
  ["1.0^git1", "1.0.1", -1],
  ["1_0", "1.0", 0],
  ["5.14.0-427.13.1.el9_4", "5.14.0-362.el9", 1],
  ["3.0.7-25.el9", "3.0.7", 0],
  ["1:1.0-1", "2.0-1", 1],
]) {
  total++;
  const got = compareRpm(a, b);
  const ok = got === expected;
  if (!ok) failures++;
  console.log(`  ${ok ? "✓" : "✗"} ${a} vs ${b}: expected ${expected} got ${got}`);
}

console.log(`\n${total - failures}/${total} passed`);
assert.strictEqual(failures, 0, `${failures} case(s) failed`);
