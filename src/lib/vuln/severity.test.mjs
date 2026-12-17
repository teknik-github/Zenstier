// Advisory severity: CVSS scoring, distro priorities, OSV record summaries.
//
// Run with: node --experimental-strip-types src/lib/vuln/severity.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import {
  cvss2BaseScore,
  cvss3BaseScore,
  deriveSeverity,
  severitiesAtLeast,
  severityFromPriority,
  severityFromScore,
  summariseAdvisory,
} from "./severity.ts";

test("CVSS v3 base scores match the reference calculator", () => {
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"), 5.3);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H"), 7.3);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10);
  assert.equal(cvss3BaseScore("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"), 5.9);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N"), 6.4);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0);
  assert.equal(cvss3BaseScore("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), null);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:X/AC:L"), null);
});

test("CVSS v2 base scores", () => {
  assert.equal(cvss2BaseScore("AV:N/AC:L/Au:N/C:P/I:P/A:P"), 7.5);
  assert.equal(cvss2BaseScore("AV:N/AC:L/Au:N/C:C/I:C/A:C"), 10);
  assert.equal(cvss2BaseScore("AV:L/AC:L/Au:N/C:P/I:N/A:N"), 2.1);
});

test("score and priority buckets", () => {
  assert.equal(severityFromScore(9.8), "CRITICAL");
  assert.equal(severityFromScore(7.0), "HIGH");
  assert.equal(severityFromScore(6.9), "MEDIUM");
  assert.equal(severityFromScore(3.9), "LOW");
  assert.equal(severityFromScore(0), "LOW");
  assert.equal(severityFromPriority("Important"), "HIGH");
  assert.equal(severityFromPriority("moderate"), "MEDIUM");
  assert.equal(severityFromPriority("negligible"), "LOW");
  assert.equal(severityFromPriority("unimportant"), "LOW");
  assert.equal(severityFromPriority("low**"), "LOW");
  assert.equal(severityFromPriority("not yet assigned"), null);
  assert.equal(severityFromPriority(undefined), null);
  assert.deepEqual(severitiesAtLeast(3), ["CRITICAL", "HIGH"]);
  assert.deepEqual(severitiesAtLeast(1), ["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
});

test("the distribution's rating wins over CVSS", () => {
  // Shape of UBUNTU-CVE-2022-1292 on api.osv.dev.
  const ubuntu = {
    id: "UBUNTU-CVE-2022-1292",
    severity: [
      { type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
      { type: "Ubuntu", score: "medium" },
    ],
  };
  assert.deepEqual(deriveSeverity(ubuntu), { severity: "MEDIUM", score: 9.8 });
  // AlmaLinux: no severity array, Red Hat style prefix in the summary.
  assert.deepEqual(deriveSeverity({ id: "ALSA-2023:0946", summary: "Moderate: openssl security and bug fix update" }), {
    severity: "MEDIUM",
    score: null,
  });
  // Debian: urgency not assigned, so the vector decides.
  const debian = {
    id: "DEBIAN-CVE-2023-2975",
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N" }],
    affected: [{ package: { ecosystem: "Debian:12", name: "openssl" }, ecosystem_specific: { urgency: "not yet assigned" } }],
  };
  assert.deepEqual(deriveSeverity(debian), { severity: "MEDIUM", score: 5.3 });
  assert.deepEqual(deriveSeverity({ id: "X-1" }), { severity: "UNKNOWN", score: null });
  assert.deepEqual(deriveSeverity({ id: "X-2", severity: [{ type: "CVSS_V4", score: "CVSS:4.0/AV:N" }] }), {
    severity: "UNKNOWN",
    score: null,
  });
  assert.deepEqual(deriveSeverity({ id: "X-3", database_specific: { severity: "HIGH" } }).severity, "HIGH");
});

test("summaries collect CVE ids from the id, aliases, upstream and related", () => {
  const s = summariseAdvisory({
    id: "ALSA-2023:0946",
    summary: "Moderate: openssl security and bug fix update",
    upstream: ["CVE-2023-0286", "CVE-2022-4304"],
    related: ["CVE-2023-0286"],
    aliases: null,
    published: "2023-02-28T00:00:00Z",
    modified: "2026-10-29T11:31:23Z",
    affected: [
      {
        package: { ecosystem: "AlmaLinux:9", name: "openssl" },
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1:3.0.1-47.el9_1" }] }],
      },
      { package: { ecosystem: "AlmaLinux:9", name: "openssl-libs" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "1:3.0.1-47.el9_1" }] }] },
    ],
  });
  assert.deepEqual(s.cves, ["CVE-2022-4304", "CVE-2023-0286"]);
  assert.equal(s.severity, "MEDIUM");
  assert.deepEqual(s.affected, [
    { e: "AlmaLinux:9", n: "openssl", f: ["1:3.0.1-47.el9_1"] },
    { e: "AlmaLinux:9", n: "openssl-libs", f: ["1:3.0.1-47.el9_1"] },
  ]);
  const u = summariseAdvisory({ id: "UBUNTU-CVE-2022-1292", details: "The c_rehash script does not sanitise. More text." , aliases: ["GHSA-xxxx"] });
  assert.deepEqual(u.cves, ["CVE-2022-1292"]);
  assert.deepEqual(u.aliases, ["CVE-2022-1292", "GHSA-xxxx"]);
  assert.equal(u.summary, "The c_rehash script does not sanitise.");
});
