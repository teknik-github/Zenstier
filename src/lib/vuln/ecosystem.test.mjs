// OSV ecosystem mapping and query keys for the vulnerability scan.
//
// Run with: node --experimental-strip-types src/lib/vuln/ecosystem.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import { isPartialInventory, osvEcosystem, queryKeys } from "./ecosystem.ts";

test("supported distributions map to OSV's ecosystem names", () => {
  const cases = [
    ["ubuntu", "22.04", "dpkg", "Ubuntu:22.04:LTS", "deb"],
    ["ubuntu", "24.04", "dpkg", "Ubuntu:24.04:LTS", "deb"],
    ["ubuntu", "24.10", "dpkg", "Ubuntu:24.10", "deb"],
    ["ubuntu", "23.04", "dpkg", "Ubuntu:23.04", "deb"], // odd year: not LTS
    ["Ubuntu", "20.04", undefined, "Ubuntu:20.04:LTS", "deb"],
    ["debian", "12", "dpkg", "Debian:12", "deb"],
    ["debian", "11", "dpkg", "Debian:11", "deb"],
    ["almalinux", "9.3", "rpm", "AlmaLinux:9", "rpm"],
    ["rocky", "8.9", "rpm", "Rocky Linux:8", "rpm"],
    ["alpine", "3.18.4", "apk", "Alpine:v3.18", "apk"],
    ["alpine", "3.20.0", "apk", "Alpine:v3.20", "apk"],
  ];
  for (const [os, version, pm, ecosystem, kind] of cases) {
    assert.deepEqual(osvEcosystem(os, version, pm), { ok: true, ecosystem, kind }, `${os} ${version}`);
  }
});

test("unknown or unversioned systems are unsupported, not errors", () => {
  for (const [os, version, pm] of [
    ["fedora", "39", "rpm"],
    ["rhel", "9.3", "rpm"],
    ["arch", "", undefined],
    ["debian", "", "dpkg"], // testing/unstable
    ["ubuntu", "jammy", "dpkg"],
    [null, null, null],
    ["ubuntu", "22.04", "rpm"], // inventory does not match the OS
  ]) {
    const r = osvEcosystem(os, version, pm);
    assert.equal(r.ok, false, `${os} ${version}`);
    assert.equal(typeof r.reason, "string");
  }
});

test("deb keys use the source package and version, deduplicated", () => {
  const keys = queryKeys("deb", [
    { name: "libssl3", version: "3.0.2-0ubuntu1.15", source: "openssl" },
    { name: "openssl", version: "3.0.2-0ubuntu1.15" },
    { name: "binnmu", version: "1:2.0-1+b1", source: "binnmu-src", source_version: "1:2.0-1" },
    { name: "bash", version: "5.1-6ubuntu1" },
  ]);
  assert.deepEqual(keys, [
    { name: "bash", version: "5.1-6ubuntu1", binaries: ["bash"] },
    { name: "binnmu-src", version: "1:2.0-1", binaries: ["binnmu"] },
    { name: "openssl", version: "3.0.2-0ubuntu1.15", binaries: ["libssl3", "openssl"] },
  ]);
});

test("rpm keys keep binary names with the epoch-qualified version", () => {
  const keys = queryKeys("rpm", [
    { name: "openssl-libs", version: "3.0.7-24.el9", source: "openssl", source_version: "1:3.0.7-24.el9" },
    { name: "bash", version: "5.1.8-6.el9_1" },
  ]);
  assert.deepEqual(keys, [
    { name: "bash", version: "5.1.8-6.el9_1", binaries: ["bash"] },
    { name: "openssl-libs", version: "1:3.0.7-24.el9", binaries: ["openssl-libs"] },
  ]);
});

test("apk keys use the origin", () => {
  const keys = queryKeys("apk", [
    { name: "libssl3", version: "3.1.4-r1", source: "openssl" },
    { name: "libcrypto3", version: "3.1.4-r1", source: "openssl" },
  ]);
  assert.deepEqual(keys, [{ name: "openssl", version: "3.1.4-r1", binaries: ["libcrypto3", "libssl3"] }]);
});

test("a cut package list is a partial inventory", () => {
  assert.equal(isPartialInventory({ packagesTotal: 3000, packages: new Array(1500) }), true);
  assert.equal(isPartialInventory({ packagesTotal: 1500, packages: new Array(1500) }), false);
});
