// Version ordering, fixed-version choice, findings, diff/resolution, ignore
// expiry and alert text for the vulnerability scan.
//
// Run with: node --experimental-strip-types src/lib/vuln/match.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import {
  activeIgnore,
  atOrAbove,
  compareApk,
  compareDeb,
  compareRpm,
  computeFindings,
  diffFindings,
  isIgnoreActive,
  pickFixedVersion,
  vulnAlertDetail,
} from "./match.ts";

const sign = (n) => Math.sign(n);

test("dpkg version ordering", () => {
  const lt = [
    ["1.0", "1.1"],
    ["1.0~rc1", "1.0"],
    ["1.0", "1.0-1"],
    ["3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.15"],
    ["3.0.2-0ubuntu1", "3.0.2-0ubuntu1.1"],
    ["2:1.0", "1:9.9"].reverse(),
    ["1.2.3-1", "1.2.3-1+deb12u1"],
    ["1.0a", "1.0b"],
    ["1.0-1~bpo1", "1.0-1"],
    ["3.0.9-1", "3.0.10-1~deb12u1"],
  ];
  for (const [a, b] of lt) {
    assert.equal(sign(compareDeb(a, b)), -1, `${a} < ${b}`);
    assert.equal(sign(compareDeb(b, a)), 1, `${b} > ${a}`);
  }
  assert.equal(compareDeb("1:2.0-1", "1:2.0-1"), 0);
  assert.equal(compareDeb("1.0-0", "1.0"), 0);
});

test("rpm version ordering", () => {
  const lt = [
    ["3.0.1-41.el9_0", "3.0.1-47.el9_1"],
    ["3.0.1-47.el9_1", "1:3.0.1-41.el9_0"], // epoch wins
    ["1.0~rc1-1", "1.0-1"],
    ["1.0-1", "1.0^git1-1"],
    ["2.34-60.el9", "2.34-100.el9"],
    ["5.14.0-362.8.1.el9_3", "5.14.0-362.13.1.el9_3"],
    ["1.a-1", "1.1-1"],
  ];
  for (const [a, b] of lt) {
    assert.equal(sign(compareRpm(a, b)), -1, `${a} < ${b}`);
    assert.equal(sign(compareRpm(b, a)), 1, `${b} > ${a}`);
  }
  assert.equal(compareRpm("0:1.0-1", "1.0-1"), 0);
});

test("apk version ordering", () => {
  const lt = [
    ["3.1.0-r0", "3.1.4-r1"],
    ["3.1.4-r1", "3.1.4-r2"],
    ["1.2.3_rc1-r0", "1.2.3-r0"],
    ["1.2.3-r0", "1.2.3_p1-r0"],
    ["1.2.3a-r0", "1.2.3b-r0"],
    ["1.36.1-r5", "1.36.1-r7"],
  ];
  for (const [a, b] of lt) {
    assert.equal(sign(compareApk(a, b)), -1, `${a} < ${b}`);
    assert.equal(sign(compareApk(b, a)), 1, `${b} > ${a}`);
  }
});

test("the lowest fix above the installed version applies", () => {
  assert.equal(pickFixedVersion("deb", "3.0.2-0ubuntu1.10", ["3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.15", "3.0.1-1"]), "3.0.2-0ubuntu1.12");
  assert.equal(pickFixedVersion("deb", "3.0.2-0ubuntu1.20", ["3.0.2-0ubuntu1.15"]), null);
  assert.equal(pickFixedVersion("rpm", "1:3.0.1-41.el9_0", ["1:3.0.1-47.el9_1"]), "1:3.0.1-47.el9_1");
  assert.equal(pickFixedVersion("apk", "3.1.0-r0", []), null);
});

const advisories = new Map([
  ["UBUNTU-CVE-2024-0001", { id: "UBUNTU-CVE-2024-0001", cves: ["CVE-2024-0001"], affected: [{ e: "Ubuntu:22.04:LTS", n: "openssl", f: ["3.0.2-0ubuntu1.16"] }, { e: "Ubuntu:20.04:LTS", n: "openssl", f: ["1.1.1f-1ubuntu2.22"] }] }],
  ["UBUNTU-CVE-2024-0002", { id: "UBUNTU-CVE-2024-0002", cves: ["CVE-2024-0002"], affected: [{ e: "Ubuntu:22.04:LTS", n: "openssl", f: [] }] }],
  // Covers both CVEs above: dropped as a duplicate.
  ["USN-7000-1", { id: "USN-7000-1", cves: ["CVE-2024-0001", "CVE-2024-0002"], affected: [{ e: "Ubuntu:22.04:LTS", n: "openssl", f: ["3.0.2-0ubuntu1.16"] }] }],
  // Covers a CVE without a per-CVE record: kept.
  ["USN-7001-1", { id: "USN-7001-1", cves: ["CVE-2024-0009"], affected: [{ e: "Ubuntu:22.04:LTS", n: "openssl", f: ["3.0.2-0ubuntu1.17"] }] }],
]);

test("findings per scanned package, with notices deduplicated", () => {
  const found = computeFindings(
    "Ubuntu:22.04:LTS",
    "deb",
    [
      { name: "openssl", version: "3.0.2-0ubuntu1.15", binaries: ["libssl3", "openssl"], vulnIds: ["UBUNTU-CVE-2024-0001", "UBUNTU-CVE-2024-0002", "USN-7000-1", "USN-7001-1"] },
      { name: "bash", version: "5.1-6ubuntu1", binaries: ["bash"], vulnIds: [] },
    ],
    advisories,
  );
  assert.deepEqual(
    found.map((f) => [f.advisoryId, f.fixedVersion]),
    [
      ["UBUNTU-CVE-2024-0001", "3.0.2-0ubuntu1.16"],
      ["UBUNTU-CVE-2024-0002", null],
      ["USN-7001-1", "3.0.2-0ubuntu1.17"],
    ],
  );
  assert.deepEqual(found[0].binaries, ["libssl3", "openssl"]);
});

test("diff: new, kept and resolved findings", () => {
  const open = [
    { id: "f1", advisoryId: "A", packageName: "openssl" },
    { id: "f2", advisoryId: "B", packageName: "curl" },
    { id: "f3", advisoryId: "C", packageName: "zlib" },
  ];
  const computed = [
    { advisoryId: "A", packageName: "openssl", installedVersion: "1", fixedVersion: "2", binaries: [] },
    { advisoryId: "D", packageName: "openssl", installedVersion: "1", fixedVersion: null, binaries: [] },
  ];
  const full = diffFindings(open, computed, { partial: false, scannedPackages: new Set(["openssl", "curl"]) });
  assert.deepEqual(full.created.map((f) => f.advisoryId), ["D"]);
  assert.deepEqual(full.kept.map((k) => k.id), ["f1"]);
  assert.deepEqual(full.resolved.sort(), ["f2", "f3"]);

  // Partial: zlib was cut from the list, so its finding stays open; curl was
  // in the list without the advisory, so it was upgraded.
  const partial = diffFindings(open, computed, { partial: true, scannedPackages: new Set(["openssl", "curl"]) });
  assert.deepEqual(partial.resolved, ["f2"]);
});

test("ignores: device beats team-wide, expired ones lapse", () => {
  const now = new Date("2026-12-17T12:00:00Z");
  const past = new Date("2026-12-01T00:00:00Z");
  const future = new Date("2027-01-01T00:00:00Z");
  const rules = [
    { id: "team", advisoryId: "A", deviceId: null, expiresAt: future },
    { id: "dev", advisoryId: "A", deviceId: "d1", expiresAt: null },
    { id: "expired", advisoryId: "B", deviceId: "d1", expiresAt: past },
    { id: "other", advisoryId: "C", deviceId: "d2", expiresAt: null },
  ];
  assert.equal(activeIgnore(rules, "A", "d1", now)?.id, "dev");
  assert.equal(activeIgnore(rules, "A", "d9", now)?.id, "team");
  assert.equal(activeIgnore(rules, "B", "d1", now), null);
  assert.equal(activeIgnore(rules, "C", "d1", now), null);
  assert.equal(isIgnoreActive({ expiresAt: now }, now), false);
  assert.equal(isIgnoreActive({ expiresAt: null }, now), true);
  // Once the team-wide one expires, other devices are no longer covered.
  assert.equal(activeIgnore(rules, "A", "d9", new Date("2027-02-01T00:00:00Z")), null);
});

test("alert threshold and text", () => {
  const f = [
    { advisoryId: "UBUNTU-CVE-2024-0001", cves: ["CVE-2024-0001"], packageName: "openssl", severity: "HIGH" },
    { advisoryId: "UBUNTU-CVE-2024-0002", cves: ["CVE-2024-0002"], packageName: "openssl", severity: "LOW" },
    { advisoryId: "USN-1", cves: [], packageName: "curl", severity: "CRITICAL" },
    { advisoryId: "X", cves: [], packageName: "zlib", severity: "UNKNOWN" },
  ];
  assert.deepEqual(atOrAbove(f, 3).map((x) => x.advisoryId), ["UBUNTU-CVE-2024-0001", "USN-1"]);
  assert.equal(atOrAbove(f, 1).length, 3);
  assert.equal(
    vulnAlertDetail("web-01", atOrAbove(f, 3)),
    "web-01: 2 new vulnerabilities (1 critical, 1 high): USN-1 in curl, CVE-2024-0001 in openssl",
  );
  assert.match(vulnAlertDetail("web-01", f, 2), /4 new vulnerabilities .* and 2 more$/);
});
