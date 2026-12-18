// IP/CIDR parsing and matching, X-Forwarded-For resolution, access verdicts.
//
// Run with: node --experimental-strip-types src/lib/ip.test.mjs
import assert from "node:assert/strict";
import { isIP } from "node:net";
import {
  cidrContains,
  evaluateIpAccess,
  formatCidr,
  ipMatchesAny,
  normalizeIp,
  parseCidr,
  parseCidrList,
  parseForwardedElement,
  parseIp,
  parseTrustedProxies,
  resolveClientAddress,
} from "./ip.ts";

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

// ── Addresses ──────────────────────────────────────────────────────────────

test("IPv4 canonical forms", () => {
  assert.equal(normalizeIp("192.0.2.1"), "192.0.2.1");
  assert.equal(normalizeIp(" 10.0.0.255 "), "10.0.0.255");
  assert.equal(normalizeIp("0.0.0.0"), "0.0.0.0");
  assert.equal(normalizeIp("255.255.255.255"), "255.255.255.255");
});

test("IPv4 rejects malformed input", () => {
  for (const bad of [
    "",
    "1.2.3",
    "1.2.3.4.5",
    "256.1.1.1",
    "1.2.3.-1",
    "01.2.3.4",
    "1.2.3.04",
    "1..3.4",
    "1.2.3.4 ",
    "a.b.c.d",
    "1.2.3.4/32",
    "1.2.3.4:80",
    "0x7f.0.0.1",
    "1e2.0.0.1",
  ]) {
    // Surrounding whitespace is trimmed, so only test inner junk for that one.
    if (bad === "1.2.3.4 ") continue;
    assert.equal(parseIp(bad), null, `accepted ${JSON.stringify(bad)}`);
  }
});

test("IPv6 compression follows RFC 5952", () => {
  assert.equal(normalizeIp("::"), "::");
  assert.equal(normalizeIp("::1"), "::1");
  assert.equal(normalizeIp("1::"), "1::");
  assert.equal(normalizeIp("2001:DB8:0:0:0:0:0:1"), "2001:db8::1");
  assert.equal(normalizeIp("2001:0db8:0000:0000:0001:0000:0000:0001"), "2001:db8::1:0:0:1");
  // A single zero group is not compressed.
  assert.equal(normalizeIp("2001:db8:0:1:1:1:1:1"), "2001:db8:0:1:1:1:1:1");
  // Equal runs: the first is compressed.
  assert.equal(normalizeIp("2001:0:0:1:0:0:1:1"), "2001::1:0:0:1:1");
  // Longest run wins.
  assert.equal(normalizeIp("1:0:0:1:0:0:0:1"), "1:0:0:1::1");
  assert.equal(normalizeIp("fe80:0:0:0:0:0:0:0"), "fe80::");
});

test("IPv6 with embedded IPv4", () => {
  assert.equal(normalizeIp("64:ff9b::192.0.2.33"), "64:ff9b::c000:221");
  assert.equal(normalizeIp("::192.0.2.1"), "::c000:201");
  assert.equal(normalizeIp("1:2:3:4:5:6:1.2.3.4"), "1:2:3:4:5:6:102:304");
});

test("IPv4-mapped IPv6 becomes IPv4", () => {
  assert.equal(normalizeIp("::ffff:192.0.2.1"), "192.0.2.1");
  assert.equal(normalizeIp("::FFFF:c000:0201"), "192.0.2.1");
  assert.equal(normalizeIp("0:0:0:0:0:ffff:10.1.2.3"), "10.1.2.3");
  assert.deepEqual(parseIp("::ffff:127.0.0.1"), { version: 4, bytes: [127, 0, 0, 1] });
  // ::ffff:0:a.b.c.d (IPv4-translated) is a different thing and stays IPv6.
  assert.equal(parseIp("::ffff:0:192.0.2.1")?.version, 6);
});

test("IPv6 zone ids are dropped", () => {
  assert.equal(normalizeIp("fe80::1%eth0"), "fe80::1");
  assert.equal(normalizeIp("fe80::1%25"), "fe80::1");
  assert.equal(parseIp("fe80::1%"), null);
});

test("IPv6 rejects malformed input", () => {
  for (const bad of [
    ":",
    ":::",
    "1:::2",
    "1::2::3",
    "1:2:3:4:5:6:7:8:9",
    "1:2:3:4:5:6:7",
    "1:2:3:4:5:6:7:8::",
    "::1:2:3:4:5:6:7:8",
    "12345::",
    "g::1",
    ":1::",
    "1::2:",
    "::1.2.3",
    "::256.1.1.1",
    "1:2:3:4:5:6:7:1.2.3.4",
    "[::1]",
    "::1/128",
  ]) {
    assert.equal(parseIp(bad), null, `accepted ${JSON.stringify(bad)}`);
  }
});

test("agrees with node:net on what is an address", () => {
  const samples = [
    "1.2.3.4", "::", "::1", "a:b:c:d:e:f:1:2", "a:b:c:d:e:f::", "::a:b:c:d:e:f",
    "a::b", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "::ffff:1.2.3.4",
    "1.2.3", "1:2:3:4:5:6:7", "1::2::3", "::1.2.3.4.5", "x::1",
  ];
  for (const s of samples) {
    assert.equal(parseIp(s) !== null, isIP(s) !== 0, s);
  }
});

test("round-trips random IPv6 through node's parser", () => {
  for (let n = 0; n < 500; n++) {
    const groups = Array.from({ length: 8 }, () =>
      Math.random() < 0.4 ? 0 : Math.floor(Math.random() * 0x10000),
    );
    const text = groups.map((g) => g.toString(16)).join(":");
    const canonical = normalizeIp(text);
    assert.notEqual(canonical, null, text);
    assert.equal(isIP(canonical), 6, `${text} → ${canonical}`);
    // Re-parsing the canonical form is a fixed point, and preserves the bytes
    // unless it is IPv4-mapped.
    if (!/^::ffff:/.test(canonical) || canonical.includes(".")) {
      assert.equal(normalizeIp(canonical), canonical);
    }
  }
});

// ── CIDR ───────────────────────────────────────────────────────────────────

test("CIDR parse and canonical text", () => {
  assert.equal(formatCidr(parseCidr("10.0.0.0/8")), "10.0.0.0/8");
  assert.equal(formatCidr(parseCidr("10.1.2.3/8")), "10.0.0.0/8");
  assert.equal(formatCidr(parseCidr("192.0.2.7")), "192.0.2.7");
  assert.equal(formatCidr(parseCidr("192.0.2.7/32")), "192.0.2.7");
  assert.equal(formatCidr(parseCidr("0.0.0.0/0")), "0.0.0.0/0");
  assert.equal(formatCidr(parseCidr("192.0.2.200/25")), "192.0.2.128/25");
  assert.equal(formatCidr(parseCidr("2001:DB8::1/32")), "2001:db8::/32");
  assert.equal(formatCidr(parseCidr("2001:db8::1")), "2001:db8::1");
  assert.equal(formatCidr(parseCidr("2001:db8::1/128")), "2001:db8::1");
  assert.equal(formatCidr(parseCidr("::/0")), "::/0");
  assert.equal(formatCidr(parseCidr("2001:db8:abcd:12ff::/63")), "2001:db8:abcd:12fe::/63");
});

test("IPv4-mapped CIDR becomes IPv4", () => {
  assert.equal(formatCidr(parseCidr("::ffff:10.0.0.0/104")), "10.0.0.0/8");
  assert.equal(formatCidr(parseCidr("::ffff:192.0.2.1")), "192.0.2.1");
  assert.equal(formatCidr(parseCidr("::ffff:0:0/96")), "0.0.0.0/0");
  // Shorter than /96 covers more than the mapped block, so it stays IPv6.
  assert.equal(parseCidr("::ffff:0:0/95").version, 6);
});

test("CIDR rejects malformed input", () => {
  for (const bad of [
    "10.0.0.0/33",
    "::/129",
    "10.0.0.0/",
    "10.0.0.0/-1",
    "10.0.0.0/08",
    "10.0.0.0/8/8",
    "10.0.0.0/x",
    "fe80::1%eth0/64",
    "/8",
    "",
    "example.com",
  ]) {
    assert.equal(parseCidr(bad), null, `accepted ${JSON.stringify(bad)}`);
  }
});

test("CIDR containment", () => {
  const c = (s) => parseCidr(s);
  const ip = (s) => parseIp(s);
  assert.ok(cidrContains(c("10.0.0.0/8"), ip("10.255.0.1")));
  assert.ok(!cidrContains(c("10.0.0.0/8"), ip("11.0.0.0")));
  assert.ok(cidrContains(c("192.0.2.128/25"), ip("192.0.2.255")));
  assert.ok(!cidrContains(c("192.0.2.128/25"), ip("192.0.2.127")));
  assert.ok(cidrContains(c("0.0.0.0/0"), ip("8.8.8.8")));
  assert.ok(cidrContains(c("192.0.2.7"), ip("192.0.2.7")));
  assert.ok(!cidrContains(c("192.0.2.7"), ip("192.0.2.8")));
  assert.ok(cidrContains(c("2001:db8::/32"), ip("2001:db8:ffff::1")));
  assert.ok(!cidrContains(c("2001:db8::/32"), ip("2001:db9::1")));
  assert.ok(cidrContains(c("::/0"), ip("::1")));
  // Families never match each other: ::/0 does not admit IPv4.
  assert.ok(!cidrContains(c("::/0"), ip("1.2.3.4")));
  assert.ok(!cidrContains(c("0.0.0.0/0"), ip("::1")));
  // ...except through mapping, which normalises both sides to IPv4.
  assert.ok(cidrContains(c("10.0.0.0/8"), ip("::ffff:10.9.9.9")));
  assert.ok(cidrContains(c("::ffff:10.0.0.0/104"), ip("10.9.9.9")));
  // Odd prefix boundaries.
  assert.ok(cidrContains(c("10.0.0.0/31"), ip("10.0.0.1")));
  assert.ok(!cidrContains(c("10.0.0.0/31"), ip("10.0.0.2")));
  assert.ok(cidrContains(c("2001:db8::/127"), ip("2001:db8::1")));
  assert.ok(!cidrContains(c("2001:db8::/127"), ip("2001:db8::2")));
});

test("ipMatchesAny", () => {
  assert.ok(ipMatchesAny("10.1.1.1", ["192.0.2.0/24", "10.0.0.0/8"]));
  assert.ok(!ipMatchesAny("10.1.1.1", []));
  assert.ok(!ipMatchesAny(null, ["0.0.0.0/0"]));
  assert.ok(!ipMatchesAny("not-an-ip", ["0.0.0.0/0"]));
  // A corrupt stored entry is skipped, not treated as match-all.
  assert.ok(!ipMatchesAny("10.1.1.1", ["garbage"]));
});

test("parseCidrList: lines, commas, comments, dedupe", () => {
  const r = parseCidrList("10.0.0.0/8, 192.0.2.1  # office\n\n# vpn\n2001:DB8::/32\n10.1.0.0/8\n::ffff:192.0.2.1");
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.entries, ["10.0.0.0/8", "192.0.2.1", "2001:db8::/32"]);
});

test("parseCidrList reports each bad entry", () => {
  const r = parseCidrList(["10.0.0.0/8", "nope", "1.2.3.4/40"]);
  assert.deepEqual(r.entries, ["10.0.0.0/8"]);
  assert.equal(r.errors.length, 2);
  assert.match(r.errors[0], /nope/);
});

test("parseCidrList caps the number of entries", () => {
  const many = Array.from({ length: 5 }, (_, i) => `10.0.0.${i}`).join("\n");
  assert.equal(parseCidrList(many, 4).errors.length, 1);
  assert.equal(parseCidrList(many, 5).errors.length, 0);
});

// ── TRUSTED_PROXIES ────────────────────────────────────────────────────────

test("parseTrustedProxies", () => {
  assert.deepEqual(parseTrustedProxies(undefined), { mode: "none" });
  assert.deepEqual(parseTrustedProxies(""), { mode: "none" });
  assert.deepEqual(parseTrustedProxies("  none "), { mode: "none" });
  assert.deepEqual(parseTrustedProxies("1"), { mode: "hops", hops: 1 });
  assert.deepEqual(parseTrustedProxies("2"), { mode: "hops", hops: 2 });
  const c = parseTrustedProxies("127.0.0.1, 10.0.0.0/8 ::1");
  assert.equal(c.mode, "cidrs");
  assert.deepEqual(c.cidrs.map(formatCidr), ["127.0.0.1", "10.0.0.0/8", "::1"]);
  assert.throws(() => parseTrustedProxies("0"));
  assert.throws(() => parseTrustedProxies("11"));
  assert.throws(() => parseTrustedProxies("10.0.0.0/8, bogus"));
});

// ── X-Forwarded-For elements ───────────────────────────────────────────────

test("forwarded element forms", () => {
  assert.deepEqual(parseForwardedElement("192.0.2.1"), parseIp("192.0.2.1"));
  assert.deepEqual(parseForwardedElement("192.0.2.1:4711"), parseIp("192.0.2.1"));
  assert.deepEqual(parseForwardedElement("[2001:db8::1]"), parseIp("2001:db8::1"));
  assert.deepEqual(parseForwardedElement("[2001:db8::1]:443"), parseIp("2001:db8::1"));
  assert.deepEqual(parseForwardedElement('"[2001:db8::1]:443"'), parseIp("2001:db8::1"));
  assert.deepEqual(parseForwardedElement("2001:db8::1"), parseIp("2001:db8::1"));
  assert.deepEqual(parseForwardedElement("::ffff:10.0.0.1"), parseIp("10.0.0.1"));
  assert.equal(parseForwardedElement("unknown"), null);
  assert.equal(parseForwardedElement("_hidden"), null);
  assert.equal(parseForwardedElement("[2001:db8::1]x"), null);
  assert.equal(parseForwardedElement("192.0.2.1:http"), null);
  assert.equal(parseForwardedElement("[2001:db8::1"), null);
});

// ── Client address resolution ──────────────────────────────────────────────

const NONE = parseTrustedProxies("");
const ONE = parseTrustedProxies("1");
const TWO = parseTrustedProxies("2");
const LOCAL = parseTrustedProxies("127.0.0.1, ::1, 10.0.0.0/8");

test("no header: nothing to go on", () => {
  for (const cfg of [NONE, ONE, LOCAL]) {
    assert.deepEqual(resolveClientAddress(null, cfg), { ip: null, trusted: false });
    assert.deepEqual(resolveClientAddress("", cfg), { ip: null, trusted: false });
    assert.deepEqual(resolveClientAddress(" , ", cfg), { ip: null, trusted: false });
  }
});

test("no trusted proxy: address is never trusted, spoofing cannot raise it", () => {
  // What Next sets itself for a direct connection without the header.
  assert.deepEqual(resolveClientAddress("::ffff:192.0.2.9", NONE), { ip: "192.0.2.9", trusted: false });
  // A client claiming an allowlisted address gets an untrusted result.
  assert.deepEqual(resolveClientAddress("10.0.0.1", NONE), { ip: "10.0.0.1", trusted: false });
  // Right-most, not left-most: behind an unconfigured appending proxy that is
  // the real peer and the left part is attacker-controlled.
  assert.deepEqual(resolveClientAddress("10.0.0.1, 203.0.113.5", NONE), { ip: "203.0.113.5", trusted: false });
  // And an allowlist refuses it whatever it says.
  const verdict = evaluateIpAccess(resolveClientAddress("10.0.0.1", NONE), { allowlist: ["10.0.0.0/8"] });
  assert.deepEqual(verdict, { allowed: false, reason: "unverified" });
});

test("no proxy: a direct client picks the right-most element itself", () => {
  // Next only fills X-Forwarded-For when the request has none, so a client
  // talking to Next directly decides the whole header. Each value it sends is
  // a different, untrusted address: a per-address limit keyed on it can be
  // dodged, which is why sign-in also charges one shared bucket whenever the
  // address is untrusted (login.service loginBuckets).
  const seen = new Set();
  for (let i = 1; i <= 5; i++) {
    const r = resolveClientAddress(`198.51.100.${i}`, NONE);
    assert.equal(r.trusted, false);
    seen.add(r.ip);
  }
  assert.equal(seen.size, 5);
  // Appending a fake "proxy" after it changes nothing: still untrusted.
  assert.deepEqual(resolveClientAddress("203.0.113.5, 127.0.0.1", NONE), { ip: "127.0.0.1", trusted: false });
});

test("hops: a request that bypasses the proxy can plant the client element", () => {
  // With TRUSTED_PROXIES=1 the right-most element is trusted because the
  // proxy appended it. A client reaching Next directly (not through the
  // proxy) writes that element itself, so Next must not be reachable except
  // through the proxy: bind it to 127.0.0.1 (ZENSTIER_WEB_HOST, the default).
  assert.deepEqual(resolveClientAddress("10.0.0.1", ONE), { ip: "10.0.0.1", trusted: true });
});

test("hop count", () => {
  // One appending proxy: the right-most element is what it saw.
  assert.deepEqual(resolveClientAddress("203.0.113.5", ONE), { ip: "203.0.113.5", trusted: true });
  // A client-supplied prefix is ignored.
  assert.deepEqual(resolveClientAddress("10.0.0.1, 203.0.113.5", ONE), { ip: "203.0.113.5", trusted: true });
  assert.deepEqual(resolveClientAddress("10.0.0.1,203.0.113.5", ONE), { ip: "203.0.113.5", trusted: true });
  // Two proxies: CDN then nginx.
  assert.deepEqual(resolveClientAddress("10.0.0.1, 198.51.100.7, 203.0.113.80", TWO), { ip: "198.51.100.7", trusted: true });
  // Fewer elements than hops: the left-most is the best available.
  assert.deepEqual(resolveClientAddress("198.51.100.7", TWO), { ip: "198.51.100.7", trusted: true });
  // Garbage where the client should be.
  assert.deepEqual(resolveClientAddress("10.0.0.1, unknown", ONE), { ip: null, trusted: false });
  // Ports and brackets are tolerated.
  assert.deepEqual(resolveClientAddress("[2001:db8::5]:5555", ONE), { ip: "2001:db8::5", trusted: true });
});

test("trusted CIDRs: right-most untrusted element", () => {
  assert.deepEqual(resolveClientAddress("203.0.113.5", LOCAL), { ip: "203.0.113.5", trusted: true });
  assert.deepEqual(resolveClientAddress("10.9.9.9, 203.0.113.5", LOCAL), { ip: "203.0.113.5", trusted: true });
  // Inner hops inside the trusted ranges are skipped.
  assert.deepEqual(resolveClientAddress("1.1.1.1, 203.0.113.5, 10.0.0.2, 127.0.0.1", LOCAL), { ip: "203.0.113.5", trusted: true });
  // IPv4-mapped proxy addresses still count as trusted.
  assert.deepEqual(resolveClientAddress("203.0.113.5, ::ffff:10.0.0.2", LOCAL), { ip: "203.0.113.5", trusted: true });
  // A request from a proxy host itself: all elements trusted, left-most wins.
  assert.deepEqual(resolveClientAddress("10.0.0.3, 127.0.0.1", LOCAL), { ip: "10.0.0.3", trusted: true });
  // Garbage before the client is found: refuse to guess.
  assert.deepEqual(resolveClientAddress("203.0.113.5, bogus, 10.0.0.2", LOCAL), { ip: null, trusted: false });
  // Garbage beyond the client does not matter.
  assert.deepEqual(resolveClientAddress("bogus, 203.0.113.5, 10.0.0.2", LOCAL), { ip: "203.0.113.5", trusted: true });
  // A spoofed trusted-looking address on the right cannot be planted: the
  // real proxy appends after it. Here nginx appended 198.51.100.1.
  assert.deepEqual(resolveClientAddress("127.0.0.1, 198.51.100.1", LOCAL), { ip: "198.51.100.1", trusted: true });
});

// ── Verdicts ───────────────────────────────────────────────────────────────

test("evaluateIpAccess", () => {
  const T = (ip) => ({ ip, trusted: true });
  const U = (ip) => ({ ip, trusted: false });
  // Nothing configured: everything passes, verified or not.
  assert.deepEqual(evaluateIpAccess(U(null), {}), { allowed: true });
  assert.deepEqual(evaluateIpAccess(U("1.2.3.4"), { allowlist: [], blocklist: [] }), { allowed: true });
  // Allowlist.
  assert.deepEqual(evaluateIpAccess(T("10.1.1.1"), { allowlist: ["10.0.0.0/8"] }), { allowed: true });
  assert.deepEqual(evaluateIpAccess(T("11.1.1.1"), { allowlist: ["10.0.0.0/8"] }), { allowed: false, reason: "not_listed" });
  assert.deepEqual(evaluateIpAccess(T(null), { allowlist: ["10.0.0.0/8"] }), { allowed: false, reason: "unverified" });
  assert.deepEqual(evaluateIpAccess(U("10.1.1.1"), { allowlist: ["10.0.0.0/8"] }), { allowed: false, reason: "unverified" });
  // Blocklist applies to the best-effort address, verified or not.
  assert.deepEqual(evaluateIpAccess(U("10.1.1.1"), { blocklist: ["10.0.0.0/8"] }), { allowed: false, reason: "blocked" });
  assert.deepEqual(evaluateIpAccess(T("10.1.1.1"), { blocklist: ["10.0.0.0/8"] }), { allowed: false, reason: "blocked" });
  assert.deepEqual(evaluateIpAccess(T("11.1.1.1"), { blocklist: ["10.0.0.0/8"] }), { allowed: true });
  // Block beats allow.
  assert.deepEqual(
    evaluateIpAccess(T("10.1.1.1"), { allowlist: ["10.0.0.0/8"], blocklist: ["10.1.0.0/16"] }),
    { allowed: false, reason: "blocked" },
  );
  // IPv6 and mapped.
  assert.deepEqual(evaluateIpAccess(T("2001:db8::9"), { allowlist: ["2001:db8::/32"] }), { allowed: true });
  assert.deepEqual(evaluateIpAccess(T("10.1.1.1"), { allowlist: ["::ffff:10.0.0.0/104"] }), { allowed: true });
});

console.log(`${passed} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
