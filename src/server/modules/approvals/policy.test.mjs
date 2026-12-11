// Allowlist and approval-policy matching.
//
// Run with: node --experimental-strip-types src/server/modules/approvals/policy.test.mjs
import assert from "node:assert";
import {
  evaluatePolicy,
  isAllowedByAllowlist,
  matchRiskyPatterns,
  validatePatternList,
} from "./policy.ts";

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

check("empty allowlist allows everything", () => {
  assert.equal(isAllowedByAllowlist("rm -rf /", []), true);
});

check("allowlist matches the whole command", () => {
  const list = ["uptime", "systemctl status *", "df -h ?"];
  assert.equal(isAllowedByAllowlist("uptime", list), true);
  assert.equal(isAllowedByAllowlist("  uptime  ", list), true);
  assert.equal(isAllowedByAllowlist("uptime -p", list), false);
  assert.equal(isAllowedByAllowlist("systemctl status nginx", list), true);
  assert.equal(isAllowedByAllowlist("systemctl restart nginx", list), false);
  assert.equal(isAllowedByAllowlist("df -h /", list), true);
  assert.equal(isAllowedByAllowlist("df -h /x", list), false);
});

check("allowlist wildcards never cross shell operators", () => {
  const list = ["systemctl status *"];
  for (const cmd of [
    "systemctl status x; rm -rf /",
    "systemctl status x && reboot",
    "systemctl status x || reboot",
    "systemctl status x | sh",
    "systemctl status $(reboot)",
    "systemctl status `reboot`",
    "systemctl status x > /etc/passwd",
    "systemctl status x\nreboot",
  ]) {
    assert.equal(isAllowedByAllowlist(cmd, list), false, cmd);
  }
});

check("literal operators in an allowlist pattern are allowed", () => {
  const list = ["ps aux | grep *"];
  assert.equal(isAllowedByAllowlist("ps aux | grep nginx", list), true);
  assert.equal(isAllowedByAllowlist("ps aux | grep nginx | sh", list), false);
});

check("escapes make wildcards literal", () => {
  assert.equal(isAllowedByAllowlist("echo *", ["echo \\*"]), true);
  assert.equal(isAllowedByAllowlist("echo x", ["echo \\*"]), false);
});

check("risky patterns match anywhere, case-insensitively", () => {
  const patterns = ["rm -rf *", "reboot", "mkfs*", "dd if=*"];
  assert.deepEqual(matchRiskyPatterns("cd /tmp && rm -rf build", patterns), ["rm -rf *"]);
  assert.deepEqual(matchRiskyPatterns("sudo REBOOT now", patterns), ["reboot"]);
  assert.deepEqual(matchRiskyPatterns("mkfs.ext4 /dev/sdb1", patterns), ["mkfs*"]);
  assert.deepEqual(matchRiskyPatterns("ls -la", patterns), []);
});

check("risky wildcards cross operators (tripwire, not a parser)", () => {
  assert.deepEqual(matchRiskyPatterns("x; rm -rf /; y", ["rm -rf *"]), ["rm -rf *"]);
});

check("matching a long hostile command stays fast", () => {
  const text = "a".repeat(8192);
  const pattern = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
  const start = Date.now();
  assert.equal(isAllowedByAllowlist(text, [pattern]), false);
  assert.deepEqual(matchRiskyPatterns(text, [pattern]), []);
  assert.ok(Date.now() - start < 500, "took too long");
});

check("validation rejects oversized and blank lists", () => {
  assert.equal(validatePatternList(["uptime"]), null);
  assert.notEqual(validatePatternList(["x".repeat(201)]), null);
  assert.notEqual(validatePatternList([" "]), null);
  assert.notEqual(validatePatternList(Array.from({ length: 51 }, (_, i) => `c${i}`)), null);
});

const base = { patterns: ["rm -rf *"], deviceThreshold: 5, ttlMinutes: 60 };

check("policy OFF never requires approval", () => {
  assert.equal(evaluatePolicy({ ...base, mode: "OFF" }, "rm -rf /", 100).required, false);
});

check("policy ALL always requires approval", () => {
  const d = evaluatePolicy({ ...base, mode: "ALL" }, "uptime", 1);
  assert.equal(d.required, true);
  assert.equal(d.reasons.length, 1);
});

check("policy CONDITIONAL trips on pattern or fan-out", () => {
  const p = { ...base, mode: "CONDITIONAL" };
  assert.equal(evaluatePolicy(p, "uptime", 5).required, false);
  assert.equal(evaluatePolicy(p, "uptime", 6).required, true);
  assert.equal(evaluatePolicy(p, "rm -rf /tmp/x", 1).required, true);
  assert.equal(evaluatePolicy(p, "rm -rf /tmp/x", 6).reasons.length, 2);
  assert.equal(
    evaluatePolicy({ ...p, deviceThreshold: null }, "uptime", 1000).required,
    false,
  );
});

if (failures) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("\nall passed");
