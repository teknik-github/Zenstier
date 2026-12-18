// Tool registry: argument validation and the read-only guarantee.
//
// Run with: node --experimental-strip-types src/server/modules/ai/tool-schemas.test.mjs
import assert from "node:assert";
import {
  TOOL_NAMES,
  TOOL_PERMISSIONS,
  parseToolCall,
  toolDefinitions,
} from "./tool-schemas.ts";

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

check("no tool can execute, transfer, open a shell or change settings", () => {
  const forbidden = /exec|dispatch|run_|terminal_open|shell|push|pull|transfer|update_agent|approve|delete|set_|write|kill|restart/i;
  for (const name of TOOL_NAMES) assert.ok(!forbidden.test(name), `suspicious tool name ${name}`);
  // The tools that write anything are known and limited: a proposal, a
  // memory note, and runbook drafts that wait for a reviewer.
  const writers = TOOL_NAMES.filter((n) => /^propose_|^remember$/.test(n));
  assert.deepEqual(writers.sort(), ["propose_command", "propose_runbook", "propose_runbook_update", "remember"]);
});

check("every tool has a permission entry; data tools need a read permission", () => {
  for (const name of TOOL_NAMES) assert.ok(name in TOOL_PERMISSIONS, name);
  for (const [name, perm] of Object.entries(TOOL_PERMISSIONS)) {
    if (perm) assert.match(perm, /:read(_logs|_transcripts)?$/, `${name} must need a read permission, got ${perm}`);
  }
  assert.equal(TOOL_PERMISSIONS.get_terminal_transcript, "terminal:read_transcripts");
  assert.equal(TOOL_PERMISSIONS.search_audit, "audit:read");
  assert.equal(TOOL_PERMISSIONS.search_commands, "command:read");
});

check("read_logs: the one device-reaching tool is narrow and validated", () => {
  assert.equal(TOOL_PERMISSIONS.read_logs, "device:read_logs");
  const ok = parseToolCall("read_logs", '{"device":"web-01","unit":"nginx.service","priority":3}');
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.args, { device: "web-01", unit: "nginx.service", since: "1h", priority: 3, lines: 100 });
  for (const bad of [
    '{"device":"w","unit":"-o cat"}',
    '{"device":"w","unit":"nginx;reboot"}',
    '{"device":"w","unit":"a b"}',
    '{"device":"w","since":"8d"}',
    '{"device":"w","since":"yesterday"}',
    '{"device":"w","since":"0m"}',
    '{"device":"w","priority":8}',
    '{"device":"w","lines":201}',
    `{"device":"w","filter":"${"x".repeat(201)}"}`,
  ]) {
    assert.equal(parseToolCall("read_logs", bad).ok, false, bad);
  }
  // No path, regex or file source: the model gets the journal only.
  const props = Object.keys(toolDefinitions(["read_logs"])[0].function.parameters.properties).sort();
  assert.deepEqual(props, ["device", "filter", "lines", "priority", "since", "unit"]);
});

check("unknown tools and bad JSON are rejected", () => {
  assert.equal(parseToolCall("dispatch_command", "{}").ok, false);
  assert.equal(parseToolCall("__proto__", "{}").ok, false);
  const bad = parseToolCall("get_device", "{device:");
  assert.equal(bad.ok, false);
  assert.match(bad.error, /not valid JSON/);
});

check("arguments are validated and defaulted", () => {
  const r = parseToolCall("get_metrics", '{"device":" web-01 "}');
  assert.equal(r.ok, true);
  assert.deepEqual(r.args, { device: "web-01", hours: 24 });
  assert.equal(parseToolCall("get_metrics", '{"device":"x","hours":9999}').ok, false);
  assert.equal(parseToolCall("get_device", "{}").ok, false);
  assert.equal(parseToolCall("list_devices", "").ok, true);
  const lim = parseToolCall("search_commands", '{"limit":500}');
  assert.equal(lim.ok, false);
  assert.match(lim.error, /limit/);
});

check("bounded strings and enums", () => {
  assert.equal(parseToolCall("remember", JSON.stringify({ scope: "team", content: "x".repeat(501) })).ok, false);
  assert.equal(parseToolCall("remember", JSON.stringify({ scope: "global", content: "abc" })).ok, false);
  assert.equal(parseToolCall("propose_command", JSON.stringify({ command: "" })).ok, false);
  assert.equal(parseToolCall("get_terminal_transcript", JSON.stringify({ sessionId: "../../etc" })).ok, false);
  assert.equal(parseToolCall("search_audit", JSON.stringify({ action: "X'; DROP" })).ok, false);
  const p = parseToolCall("propose_command", JSON.stringify({ command: "uptime" }));
  assert.deepEqual(p.args, { command: "uptime", rationale: "", devices: [] });
});

check("runbook tools are validated and read access needs a read permission", () => {
  assert.equal(TOOL_PERMISSIONS.search_runbooks, "device:read");
  assert.equal(TOOL_PERMISSIONS.get_runbook, "device:read");
  assert.equal(parseToolCall("propose_runbook", JSON.stringify({ title: "ab", whenToUse: "x", steps: "1234567890" })).ok, false);
  const ok = parseToolCall("propose_runbook", JSON.stringify({ title: "Disk full", whenToUse: "disk alert", steps: "1. check df -h" }));
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.args.tags, []);
  // An update must say why.
  assert.equal(parseToolCall("propose_runbook_update", JSON.stringify({ id: "x", steps: "1. new step here" })).ok, false);
});

check("tool definitions are valid OpenAI function specs", () => {
  const defs = toolDefinitions(TOOL_NAMES);
  assert.equal(defs.length, TOOL_NAMES.length);
  for (const d of defs) {
    assert.equal(d.type, "function");
    assert.equal(d.function.parameters.type, "object");
    assert.ok(!("$schema" in d.function.parameters));
    assert.ok(d.function.description.length > 10);
  }
  const metrics = defs.find((d) => d.function.name === "get_metrics");
  assert.deepEqual(metrics.function.parameters.required, ["device"]);
});

if (failures) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("\nall passed");
