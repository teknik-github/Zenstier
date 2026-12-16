// Agent loop limits: rounds, deadline, token budget, tool fallback.
//
// Run with: node --experimental-strip-types src/server/modules/ai/loop.test.mjs
import assert from "node:assert";
import { runAgentLoop, ToolsUnsupportedError } from "./loop.ts";

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures++;
    console.log(`FAIL ${name}\n     ${err.stack ?? err.message}`);
  }
}

const usage = (p, c) => ({ promptTokens: p, completionTokens: c, cachedTokens: 0 });
const call = (id, name = "list_devices", args = "{}") => ({ id, name, arguments: args });

/** A fake model driven by a script of rounds; records every request. */
function harness(script, { clockStep = 0, executeTool } = {}) {
  let t = 0;
  const requests = [];
  const events = [];
  const executed = [];
  const deps = {
    async callModel(messages, options) {
      requests.push({ messages: structuredClone(messages), options });
      const next = script.shift();
      if (!next) throw new Error("model called more often than scripted");
      if (typeof next === "function") return next(options);
      if (next.text) options.onText(next.text);
      return { text: next.text ?? "", toolCalls: next.toolCalls ?? [], usage: next.usage ?? usage(10, 5), finishReason: null };
    },
    async executeTool(c) {
      executed.push(c);
      if (executeTool) return executeTool(c);
      return { ok: true, summary: "ok", content: `result for ${c.id}` };
    },
    describeCall: (c) => c.name,
    emit: (e) => events.push(e),
    now: () => (t += clockStep),
  };
  return { deps, requests, events, executed };
}

const prefix = [{ role: "system", content: "S" }, { role: "user", content: "Q" }];
const suffix = [{ role: "system", content: "LIVE" }];
const limits = (o = {}) => ({ maxRounds: 8, deadline: Number.MAX_SAFE_INTEGER, tokenBudget: 1e9, tools: true, ...o });

await check("answers directly without tools", async () => {
  const h = harness([{ text: "hi" }]);
  const r = await runAgentLoop(prefix, suffix, h.deps, limits());
  assert.equal(r.text, "hi");
  assert.equal(r.rounds, 1);
  assert.equal(r.stopReason, "answered");
  assert.deepEqual(r.messages, [{ role: "assistant", content: "hi" }]);
});

await check("tool round then answer; live context stays last; results follow their call", async () => {
  const h = harness([{ toolCalls: [call("a"), call("b", "get_device", '{"device":"x"}')] }, { text: "done" }]);
  const r = await runAgentLoop(prefix, suffix, h.deps, limits());
  assert.equal(r.text, "done");
  assert.equal(r.toolCalls, 2);
  const second = h.requests[1].messages;
  assert.equal(second.at(-1).content, "LIVE");
  assert.equal(second[2].role, "assistant");
  assert.equal(second[2].tool_calls.length, 2);
  assert.deepEqual(second.slice(3, 5).map((m) => [m.role, m.tool_call_id]), [["tool", "a"], ["tool", "b"]]);
  // The prefix is byte-identical between rounds (prompt cache).
  assert.deepEqual(second.slice(0, 2), h.requests[0].messages.slice(0, 2));
  assert.ok(h.events.some((e) => e.type === "tool_start" && e.id === "a"));
  assert.ok(h.events.some((e) => e.type === "tool_end" && e.id === "b" && e.ok));
});

await check("max rounds: the last round forbids tools and the loop ends", async () => {
  const greedy = { toolCalls: [call("x")] };
  const h = harness([greedy, greedy, { toolCalls: [call("z")], text: "" }]);
  const r = await runAgentLoop(prefix, suffix, h.deps, limits({ maxRounds: 3 }));
  assert.equal(r.rounds, 3);
  assert.equal(h.requests[2].options.toolChoice, "none");
  assert.equal(h.requests[0].options.toolChoice, "auto");
  // The third round's tool call is ignored: only two calls ran.
  assert.equal(h.executed.length, 2);
  assert.equal(r.stopReason, "max_rounds");
  assert.ok(r.text.startsWith("(Stopped"));
  assert.equal(r.messages.at(-1).role, "assistant");
});

await check("deadline: no round starts after it, pending calls get refusals", async () => {
  // Each now() call advances 10; deadline 25 passes during the tool phase.
  const h = harness([{ toolCalls: [call("a"), call("b")] }, { text: "never" }], { clockStep: 10 });
  const r = await runAgentLoop(prefix, suffix, h.deps, limits({ deadline: 25 }));
  assert.equal(r.stopReason, "deadline");
  assert.equal(h.requests.length, 1);
  const toolMsgs = r.messages.filter((m) => m.role === "tool");
  assert.equal(toolMsgs.length, 2, "every call is answered");
  assert.ok(toolMsgs.some((m) => m.content.startsWith("Not run")));
  assert.equal(r.messages.at(-1).role, "assistant");
  assert.ok(h.events.some((e) => e.type === "notice"));
});

await check("token budget: stops after the round that spends it", async () => {
  const h = harness([{ toolCalls: [call("a")], usage: usage(900, 200) }, { text: "never" }]);
  const r = await runAgentLoop(prefix, suffix, h.deps, limits({ tokenBudget: 1000 }));
  assert.equal(r.stopReason, "budget");
  assert.equal(h.requests.length, 1);
  assert.deepEqual(r.usage, usage(900, 200));
});

await check("nearly spent budget forces an answer round", async () => {
  const h = harness([{ toolCalls: [call("a")], usage: usage(850, 50) }, { text: "final", usage: usage(10, 10) }]);
  const r = await runAgentLoop(prefix, suffix, h.deps, limits({ tokenBudget: 1000 }));
  assert.equal(h.requests[1].options.toolChoice, "none");
  assert.equal(r.text, "final");
});

await check("provider without tool support: falls back to plain chat once", async () => {
  const h = harness([
    () => { throw new ToolsUnsupportedError(); },
    { text: "plain answer" },
  ]);
  const r = await runAgentLoop(prefix, suffix, h.deps, limits());
  assert.equal(r.text, "plain answer");
  assert.equal(r.toolsUsed, false);
  assert.equal(h.requests[1].options.tools, false);
  assert.equal(r.rounds, 1);
  assert.ok(h.events.some((e) => e.type === "notice"));
});

await check("tools disabled: tool calls from the model are never executed", async () => {
  const h = harness([{ text: "answer", toolCalls: [call("a")] }]);
  const r = await runAgentLoop(prefix, suffix, h.deps, limits({ tools: false }));
  assert.equal(h.executed.length, 0);
  assert.equal(r.text, "answer");
});

await check("a throwing tool becomes an error result, not a crash", async () => {
  const h = harness([{ toolCalls: [call("a")] }, { text: "ok" }], {
    executeTool: () => { throw new Error("boom"); },
  });
  const r = await runAgentLoop(prefix, suffix, h.deps, limits());
  assert.equal(r.text, "ok");
  const tool = r.messages.find((m) => m.role === "tool");
  assert.ok(tool.content.includes("boom"));
  assert.ok(h.events.some((e) => e.type === "tool_end" && !e.ok));
});

await check("other provider errors propagate", async () => {
  const h = harness([() => { throw new Error("HTTP 500"); }]);
  await assert.rejects(runAgentLoop(prefix, suffix, h.deps, limits()), /HTTP 500/);
});

if (failures) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("\nall passed");
