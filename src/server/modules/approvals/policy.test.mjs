// Allowlist and approval-policy matching.
//
// Run with: node --experimental-strip-types src/server/modules/approvals/policy.test.mjs
import assert from "node:assert";
import {
  allowlistEscapeWarnings,
  evaluateActionPolicy,
  evaluatePolicy,
  isActionAllowedForRole,
  isAllowedByAllowlist,
  matchRiskyPatterns,
  policyWeakenings,
  samePolicy,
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

check("allowlist escape warnings: wildcard arguments to GTFOBins commands", () => {
  const flagged = (list) => allowlistEscapeWarnings(list).map((w) => w.pattern);
  assert.deepEqual(
    flagged(["find *", "tar *", "apt-get *", "vim *", "less *", "awk *", "env *", "/usr/bin/find / -name *", "python3 *", "sudo -u * id"]),
    ["find *", "tar *", "apt-get *", "vim *", "less *", "awk *", "env *", "/usr/bin/find / -name *", "python3 *", "sudo -u * id"],
  );
  // A wildcard in the command word matches any program.
  assert.deepEqual(flagged(["bash*", "python*", "*", "py?hon -V"]), ["bash*", "python*", "*", "py?hon -V"]);
  // Fixed commands, and wildcards after harmless ones, are fine.
  assert.deepEqual(
    flagged(["uptime", "df -h", "find /var/log -name syslog", "systemctl status *", "journalctl -u * -n *", "ls -la *", "cat /proc/loadavg"]),
    [],
  );
  // An escaped star is a literal, not a wildcard.
  assert.deepEqual(flagged(["tar \\*"]), []);
  const [w] = allowlistEscapeWarnings(["find *"]);
  assert.match(w.reason, /find with free arguments/);
});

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

// ── Actions outside dispatchCommand ──

const full = {
  ...base,
  mode: "CONDITIONAL",
  requireForTerminal: true,
  requireForFilePush: true,
};
const ACTIONS = ["TERMINAL", "FILE_PUSH", "FILE_PULL", "AGENT_UPDATE"];

check("restricted roles may only update the agent", () => {
  for (const a of ACTIONS) assert.equal(isActionAllowedForRole(a, []), true, a);
  const list = ["uptime"];
  assert.equal(isActionAllowedForRole("TERMINAL", list), false);
  assert.equal(isActionAllowedForRole("FILE_PUSH", list), false);
  assert.equal(isActionAllowedForRole("FILE_PULL", list), false);
  assert.equal(isActionAllowedForRole("AGENT_UPDATE", list), true);
});

check("actions: OFF holds nothing, ALL holds everything", () => {
  for (const a of ACTIONS) {
    assert.equal(evaluateActionPolicy({ ...full, mode: "OFF" }, a).required, false, a);
    const d = evaluateActionPolicy({ ...full, mode: "ALL" }, a);
    assert.equal(d.required, true, a);
    assert.equal(d.reasons.length, 1);
  }
});

check("actions: CONDITIONAL holds terminal and push, by toggle", () => {
  assert.equal(evaluateActionPolicy(full, "TERMINAL").required, true);
  assert.equal(evaluateActionPolicy(full, "FILE_PUSH").required, true);
  assert.equal(evaluateActionPolicy(full, "FILE_PULL").required, false);
  assert.equal(evaluateActionPolicy(full, "AGENT_UPDATE").required, false);
  const relaxed = { ...full, requireForTerminal: false, requireForFilePush: false };
  assert.equal(evaluateActionPolicy(relaxed, "TERMINAL").required, false);
  assert.equal(evaluateActionPolicy(relaxed, "FILE_PUSH").required, false);
  // The toggles do not relax ALL.
  assert.equal(evaluateActionPolicy({ ...relaxed, mode: "ALL" }, "TERMINAL").required, true);
});

// ── Policy changes ──

const cond = { ...full, patterns: ["rm -rf *", "reboot"], deviceThreshold: 5 };

check("lowering the mode is weakening", () => {
  assert.equal(policyWeakenings({ ...cond, mode: "ALL" }, cond).length, 1);
  assert.equal(policyWeakenings(cond, { ...cond, mode: "OFF" }).length, 1);
  assert.equal(policyWeakenings({ ...cond, mode: "ALL" }, { ...cond, mode: "OFF" }).length, 1);
});

check("raising the mode is not weakening, whatever else changes", () => {
  assert.deepEqual(policyWeakenings({ ...cond, mode: "OFF" }, cond), []);
  assert.deepEqual(
    policyWeakenings(cond, { ...cond, mode: "ALL", patterns: [], deviceThreshold: null }),
    [],
  );
  assert.deepEqual(
    policyWeakenings(
      { ...cond, mode: "OFF" },
      { ...cond, patterns: [], requireForTerminal: false },
    ),
    [],
  );
});

check("removing a pattern is weakening; adding or recasing is not", () => {
  assert.equal(policyWeakenings(cond, { ...cond, patterns: ["reboot"] }).length, 1);
  assert.deepEqual(policyWeakenings(cond, { ...cond, patterns: [...cond.patterns, "mkfs*"] }), []);
  assert.deepEqual(policyWeakenings(cond, { ...cond, patterns: ["RM -RF *", " reboot "] }), []);
  // Swapping one pattern for another still removes one.
  assert.equal(policyWeakenings(cond, { ...cond, patterns: ["rm -rf *", "halt"] }).length, 1);
});

check("a higher or removed threshold is weakening; lower or added is not", () => {
  assert.equal(policyWeakenings(cond, { ...cond, deviceThreshold: 10 }).length, 1);
  assert.equal(policyWeakenings(cond, { ...cond, deviceThreshold: null }).length, 1);
  assert.deepEqual(policyWeakenings(cond, { ...cond, deviceThreshold: 2 }), []);
  assert.deepEqual(
    policyWeakenings({ ...cond, deviceThreshold: null }, { ...cond, deviceThreshold: 50 }),
    [],
  );
});

check("turning off the terminal or push toggle is weakening", () => {
  assert.equal(policyWeakenings(cond, { ...cond, requireForTerminal: false }).length, 1);
  assert.equal(policyWeakenings(cond, { ...cond, requireForFilePush: false }).length, 1);
  assert.deepEqual(
    policyWeakenings(
      { ...cond, requireForTerminal: false, requireForFilePush: false },
      cond,
    ),
    [],
  );
});

check("TTL changes are never weakening", () => {
  assert.deepEqual(policyWeakenings(cond, { ...cond, ttlMinutes: 1440 }), []);
  assert.deepEqual(policyWeakenings(cond, { ...cond, ttlMinutes: 5 }), []);
});

check("under ALL, editing what ALL ignores is not weakening", () => {
  const all = { ...cond, mode: "ALL" };
  assert.deepEqual(
    policyWeakenings(all, { ...all, patterns: [], deviceThreshold: null, requireForTerminal: false }),
    [],
  );
});

check("several weakenings are all named", () => {
  const w = policyWeakenings(cond, {
    ...cond,
    patterns: [],
    deviceThreshold: null,
    requireForTerminal: false,
    requireForFilePush: false,
  });
  assert.equal(w.length, 4);
});

check("samePolicy ignores pattern order only", () => {
  assert.equal(samePolicy(cond, { ...cond, patterns: ["reboot", "rm -rf *"] }), true);
  assert.equal(samePolicy(cond, { ...cond, ttlMinutes: 61 }), false);
  assert.equal(samePolicy(cond, { ...cond, requireForFilePush: false }), false);
});


// ── AI-proposed commands ──

check("AI proposals are held in every mode when the setting is on", () => {
  const ai = { aiProposal: true };
  const off = { ...base, mode: "OFF", requireForAiProposals: true };
  const d = evaluatePolicy(off, "uptime", 1, ai);
  assert.equal(d.required, true);
  assert.match(d.reasons[0], /AI assistant/);
  // The same command typed by a human is not held.
  assert.equal(evaluatePolicy(off, "uptime", 1).required, false);
  // CONDITIONAL keeps its own reasons alongside.
  const c = evaluatePolicy({ ...base, mode: "CONDITIONAL", requireForAiProposals: true }, "rm -rf /tmp/x", 1, ai);
  assert.equal(c.reasons.length, 2);
  // Off: AI proposals follow the normal policy.
  assert.equal(evaluatePolicy({ ...off, requireForAiProposals: false }, "uptime", 1, ai).required, false);
  // ALL holds them anyway, with its usual single reason.
  assert.deepEqual(evaluatePolicy({ ...off, mode: "ALL" }, "uptime", 1, ai).reasons.length, 1);
});

check("turning off the AI-proposal hold is weakening in any mode but ALL", () => {
  const on = { ...cond, requireForAiProposals: true };
  const offAi = { ...on, requireForAiProposals: false };
  assert.equal(policyWeakenings(on, offAi).length, 1);
  assert.equal(policyWeakenings({ ...on, mode: "OFF" }, { ...offAi, mode: "OFF" }).length, 1);
  assert.equal(policyWeakenings(on, { ...offAi, mode: "OFF" }).length, 2);
  assert.deepEqual(policyWeakenings({ ...on, mode: "ALL" }, { ...offAi, mode: "ALL" }), []);
  assert.deepEqual(policyWeakenings(offAi, on), []);
  assert.equal(samePolicy(on, offAi), false);
});

if (failures) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("\nall passed");
