// OpenAI-compatible stream parsing, tool-call deltas included.
//
// Run with: node --experimental-strip-types src/server/modules/ai/stream.test.mjs
import assert from "node:assert";
import {
  MAX_TOOL_CALLS_PER_ROUND,
  SseDecoder,
  TurnAccumulator,
  normaliseUsage,
  parseSseChunks,
} from "./stream.ts";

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

const frame = (obj) => `data: ${JSON.stringify(obj)}\n\n`;
const delta = (d, extra = {}) => ({ choices: [{ index: 0, delta: d, ...extra }] });

check("text deltas stream in order and frames may split anywhere", () => {
  const body = frame(delta({ content: "Hel" })) + frame(delta({ content: "lo" })) + "data: [DONE]\n\n";
  // Split into 3-byte chunks to cut frames mid-JSON.
  const chunks = body.match(/[\s\S]{1,3}/g);
  const seen = [];
  const acc = parseSseChunks(chunks, (d) => seen.push(d));
  assert.deepEqual(seen, ["Hel", "lo"]);
  assert.equal(acc.text, "Hello");
  assert.deepEqual(acc.toolCalls, []);
});

check("CRLF line endings and comments are handled", () => {
  const dec = new SseDecoder();
  const out = dec.push(`: keepalive\r\n\r\ndata: {"a":1}\r\n\r\n`);
  assert.deepEqual(out, ['{"a":1}']);
});

check("a final frame without a trailing blank line is flushed", () => {
  const acc = parseSseChunks([`data: ${JSON.stringify(delta({ content: "x" }))}`]);
  assert.equal(acc.text, "x");
});

check("fragmented tool calls are reassembled by index (OpenAI/DeepSeek style)", () => {
  const chunks = [
    frame(delta({ tool_calls: [{ index: 0, id: "call_a", type: "function", function: { name: "get_device", arguments: "" } }] })),
    frame(delta({ tool_calls: [{ index: 0, function: { arguments: '{"dev' } }] })),
    frame(delta({ tool_calls: [{ index: 1, id: "call_b", function: { name: "list_alerts", arguments: "{}" } }] })),
    frame(delta({ tool_calls: [{ index: 0, function: { arguments: 'ice":"web-01"}' } }] })),
    frame({ choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }] }),
  ];
  const acc = parseSseChunks(chunks);
  assert.deepEqual(acc.toolCalls, [
    { id: "call_a", name: "get_device", arguments: '{"device":"web-01"}' },
    { id: "call_b", name: "list_alerts", arguments: "{}" },
  ]);
  assert.equal(acc.finishReason, "tool_calls");
});

check("whole tool calls without index, with object arguments (Ollama style)", () => {
  const acc = new TurnAccumulator();
  acc.apply({
    choices: [{ message: { tool_calls: [
      { id: "x1", function: { name: "get_device", arguments: { device: "db-01" } } },
      { id: "x2", function: { name: "get_metrics", arguments: { device: "db-01", hours: 3 } } },
    ] } }],
  });
  assert.equal(acc.toolCalls.length, 2);
  assert.deepEqual(JSON.parse(acc.toolCalls[1].arguments), { device: "db-01", hours: 3 });
});

check("missing ids get stable placeholders and nameless calls are dropped", () => {
  const acc = new TurnAccumulator();
  acc.apply(delta({ tool_calls: [{ index: 0, function: { name: "list_devices" } }, { index: 1, function: { arguments: "{}" } }] }));
  assert.deepEqual(acc.toolCalls, [{ id: "call_0", name: "list_devices", arguments: "{}" }]);
});

check("tool calls per round are capped", () => {
  const acc = new TurnAccumulator();
  const many = Array.from({ length: 20 }, (_, i) => ({ index: i, id: `c${i}`, function: { name: "list_devices", arguments: "{}" } }));
  acc.apply(delta({ tool_calls: many }));
  assert.equal(acc.toolCalls.length, MAX_TOOL_CALLS_PER_ROUND);
});

check("oversized arguments are cut, not unbounded", () => {
  const acc = new TurnAccumulator();
  acc.apply(delta({ tool_calls: [{ index: 0, id: "c", function: { name: "remember", arguments: "x".repeat(50_000) } }] }));
  acc.apply(delta({ tool_calls: [{ index: 0, function: { arguments: "y".repeat(50_000) } }] }));
  assert.ok(acc.toolCalls[0].arguments.length <= 16_000);
});

check("usage: DeepSeek and OpenAI cached-token shapes", () => {
  assert.deepEqual(normaliseUsage({ prompt_tokens: 100, completion_tokens: 20, prompt_cache_hit_tokens: 80 }), {
    promptTokens: 100, completionTokens: 20, cachedTokens: 80,
  });
  assert.deepEqual(normaliseUsage({ prompt_tokens: 100, completion_tokens: 5, prompt_tokens_details: { cached_tokens: 64 } }), {
    promptTokens: 100, completionTokens: 5, cachedTokens: 64,
  });
  assert.equal(normaliseUsage(null), null);
  // Cached never exceeds prompt; junk becomes 0.
  assert.deepEqual(normaliseUsage({ prompt_tokens: 10, completion_tokens: "x", prompt_cache_hit_tokens: 99 }), {
    promptTokens: 10, completionTokens: 0, cachedTokens: 10,
  });
});

check("usage on the final chunk with empty choices is captured", () => {
  const acc = parseSseChunks([frame(delta({ content: "a" })), frame({ choices: [], usage: { prompt_tokens: 7, completion_tokens: 1 } })]);
  assert.deepEqual(acc.usage, { promptTokens: 7, completionTokens: 1, cachedTokens: 0 });
});

check("garbage frames are ignored", () => {
  const acc = parseSseChunks(["data: {not json\n\n", frame(delta({ content: "ok" }))]);
  assert.equal(acc.text, "ok");
});

if (failures) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("\nall passed");
