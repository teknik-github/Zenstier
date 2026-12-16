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

console.log("firewall");
// Rules shaped as the agent reports them (agent/internal/facts testdata).
function fw(overrides = {}) {
  return {
    ufw_installed: true,
    status: "active",
    default_incoming: "deny",
    default_outgoing: "allow",
    default_routed: "deny",
    logging: "low",
    rules: [
      { number: 1, action: "deny", direction: "in", proto: "any", from: "203.0.113.99", to: "any" },
      { number: 2, action: "allow", direction: "in", proto: "tcp", port: "22", from: "203.0.113.0/24", to: "any" },
      { number: 3, action: "allow", direction: "in", proto: "tcp", port: "80,443", from: "any", to: "any" },
      { number: 4, action: "limit", direction: "in", proto: "tcp", port: "2200", from: "any", to: "any" },
      { number: 5, action: "allow", direction: "out", proto: "udp", port: "53", from: "any", to: "any" },
      { number: 6, action: "allow", direction: "in", proto: "udp", port: "8000:8100", from: "2001:db8::/32", to: "any", v6: true },
      { number: 7, action: "allow", direction: "in", proto: "any", from: "198.51.100.7", to: "any" },
    ],
    pending_rollbacks: [],
    ...overrides,
  };
}
const withFw = (o, f2b) => facts({ firewall: fw(o), fail2ban: f2b });
const portRule = (port, allowedSources = [], proto = "tcp") => ({ type: "firewall_port_restricted", proto, port, allowedSources });

check("enabled: active passes", evaluate({ type: "firewall_enabled" }, withFw(), NOW), "PASS");
check("enabled: inactive fails", evaluate({ type: "firewall_enabled" }, withFw({ status: "inactive" }), NOW), "FAIL", "inactive");
check("enabled: not installed fails", evaluate({ type: "firewall_enabled" }, withFw({ ufw_installed: false, status: undefined }), NOW), "FAIL", "not installed");
check("enabled: firewalld counts", evaluate({ type: "firewall_enabled" }, withFw({ status: "inactive", other_firewall: "firewalld" }), NOW), "PASS", "firewalld");
check("enabled: unreadable status is unknown", evaluate({ type: "firewall_enabled" }, withFw({ status: "unknown" }), NOW), "UNKNOWN");
check("enabled: old agent is unknown", evaluate({ type: "firewall_enabled" }, facts(), NOW), "UNKNOWN", "update the agent");
check("default deny passes", evaluate({ type: "firewall_default_incoming", expect: "deny" }, withFw(), NOW), "PASS");
check("default reject satisfies deny", evaluate({ type: "firewall_default_incoming", expect: "deny" }, withFw({ default_incoming: "reject" }), NOW), "PASS");
check("default allow fails", evaluate({ type: "firewall_default_incoming", expect: "deny" }, withFw({ default_incoming: "allow" }), NOW), "FAIL", "allow");
check("reject required, deny fails", evaluate({ type: "firewall_default_incoming", expect: "reject" }, withFw(), NOW), "FAIL");
check("default policy with ufw inactive fails", evaluate({ type: "firewall_default_incoming", expect: "deny" }, withFw({ status: "inactive" }), NOW), "FAIL", "inactive");
check("default policy under firewalld is unknown", evaluate({ type: "firewall_default_incoming", expect: "deny" }, withFw({ status: "inactive", other_firewall: "firewalld" }), NOW), "UNKNOWN");

check("ssh only from the office (and the all-ports host) passes", evaluate(portRule(22, ["203.0.113.0/24", "198.51.100.7"]), withFw(), NOW), "PASS");
check("a narrower allowed source is contained", evaluate(portRule(22, ["203.0.0.0/16", "198.51.100.0/24"]), withFw(), NOW), "PASS");
check("ssh from a source outside the list fails", evaluate(portRule(22, ["192.0.2.0/24"]), withFw(), NOW), "FAIL", "#2");
check("an all-ports rule from a host covers the port", evaluate(portRule(5432, ["203.0.113.0/24"]), withFw(), NOW), "FAIL", "#7");
check("the all-ports host can be allowed", evaluate(portRule(5432, ["198.51.100.7/32"]), withFw(), NOW), "PASS");
check("a list from anywhere fails", evaluate(portRule(443, ["203.0.113.0/24"]), withFw(), NOW), "FAIL", "from any");
check("limit counts as allow", evaluate(portRule(2200, ["203.0.113.0/24"]), withFw(), NOW), "FAIL", "#4");
check("outgoing rules do not count", evaluate(portRule(53, [], "udp"), withFw(), NOW), "FAIL", "#7");
check("deny rules do not count", evaluate(portRule(9999, ["198.51.100.7"]), withFw(), NOW), "PASS");
check("udp range by v6 source, within the list", evaluate(portRule(8080, ["2001:db8::/32", "198.51.100.7"], "udp"), withFw(), NOW), "PASS");
check("udp range by v6 source, outside the list", evaluate(portRule(8080, ["198.51.100.7"], "udp"), withFw(), NOW), "FAIL", "2001:db8::/32");
check("protocol filter: tcp check ignores udp rule", evaluate(portRule(8080, ["198.51.100.7"], "tcp"), withFw(), NOW), "PASS");
check("not allowed at all", evaluate(portRule(3306), withFw(), NOW), "FAIL", "#7");
check("not allowed at all, clean", evaluate(portRule(3306), withFw({ rules: [] }), NOW), "PASS", "No rule allows");
check("default allow fails the port", evaluate(portRule(3306), withFw({ default_incoming: "allow", rules: [] }), NOW), "FAIL", "Default incoming policy is allow");
check("inactive ufw fails the port", evaluate(portRule(22, ["203.0.113.0/24"]), withFw({ status: "inactive" }), NOW), "FAIL");
check("truncated rules leave a pass open", evaluate(portRule(3306), withFw({ rules: [], rules_truncated: true }), NOW), "UNKNOWN");

console.log("fail2ban");
const f2b = (o = {}) => ({
  installed: true,
  running: true,
  version: "1.0.2",
  jails: [{ name: "sshd", maxretry: 5, findtime: 600, bantime: 600, ignoreip: [], currently_failed: 0, total_failed: 4, currently_banned: 2, total_banned: 9, banned: ["203.0.113.7", "198.51.100.9"] }],
  total_banned: 2,
  available_jails: ["sshd", "recidive"],
  ...o,
});
check("running passes", evaluate({ type: "fail2ban_running" }, withFw({}, f2b()), NOW), "PASS", "1 jail");
check("stopped fails", evaluate({ type: "fail2ban_running" }, withFw({}, f2b({ running: false, jails: [] })), NOW), "FAIL", "not running");
check("not installed fails", evaluate({ type: "fail2ban_running" }, withFw({}, f2b({ installed: false, running: false, jails: [] })), NOW), "FAIL", "not installed");
check("old agent is unknown", evaluate({ type: "fail2ban_running" }, facts(), NOW), "UNKNOWN");
check("sshd jail active", evaluate({ type: "fail2ban_jail_active", jail: "sshd" }, withFw({}, f2b()), NOW), "PASS", "2 banned");
check("recidive not active", evaluate({ type: "fail2ban_jail_active", jail: "recidive" }, withFw({}, f2b()), NOW), "FAIL", "active: sshd");
check("jail unreadable is unknown", evaluate({ type: "fail2ban_jail_active", jail: "sshd" }, withFw({}, f2b({ jails: [], error: "socket: permission denied" })), NOW), "UNKNOWN");

console.log("agent integrity");
const integrity = { type: "agent_integrity" };
check("verified release passes", evaluate(integrity, facts(), NOW, { state: "OK", reasons: [], binaryVerdict: "release" }), "PASS", "signed release");
check("unsigned build passes on baseline", evaluate(integrity, facts(), NOW, { state: "OK", reasons: [], binaryVerdict: "unsigned" }), "PASS", "baseline");
check("suspected fails with reasons", evaluate(integrity, facts(), NOW, { state: "SUSPECTED", reasons: ["Unit file changed: /etc/systemd/system/zenstier.service"], binaryVerdict: "release" }), "FAIL", "Unit file changed");
check("never reported is unknown", evaluate(integrity, facts(), NOW, null), "UNKNOWN", "not reported");
check("does not need an inventory", evaluate(integrity, null, NOW, { state: "OK", reasons: [], binaryVerdict: "release" }), "PASS");

console.log(`\n${total - failures}/${total} passed`);
assert.strictEqual(failures, 0, `${failures} case(s) failed`);
