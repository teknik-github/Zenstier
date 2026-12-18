// node --experimental-strip-types src/lib/output-budget.test.mjs
import assert from "node:assert/strict";
import { OutputBudget } from "./output-budget.ts";

let n = 0;
const t = async (name, fn) => { await fn(); n++; console.log(`  ✓ ${name}`); };
const empty = async () => ({ bytes: 0, chunks: 0, capped: false });

await t("stores until the byte limit, truncates once, then drops", async () => {
  const b = new OutputBudget(empty, { bytes: 100, chunks: 10 });
  assert.equal(await b.reserve("c", 60), "store");
  assert.equal(await b.reserve("c", 40), "store");
  assert.equal(await b.reserve("c", 1), "truncate");
  assert.equal(await b.reserve("c", 1), "drop");
});
await t("the chunk count is a limit too", async () => {
  const b = new OutputBudget(empty, { bytes: 1e9, chunks: 3 });
  for (let i = 0; i < 3; i++) assert.equal(await b.reserve("c", 0), "store");
  assert.equal(await b.reserve("c", 0), "truncate");
});
await t("commands are independent", async () => {
  const b = new OutputBudget(empty, { bytes: 10, chunks: 10 });
  assert.equal(await b.reserve("a", 10), "store");
  assert.equal(await b.reserve("b", 10), "store");
  assert.equal(await b.reserve("a", 1), "truncate");
});
await t("seeds from storage once, even for concurrent chunks", async () => {
  let seeds = 0;
  const b = new OutputBudget(async () => { seeds++; await new Promise((r) => setTimeout(r, 10)); return { bytes: 90, chunks: 1, capped: false }; }, { bytes: 100, chunks: 10 });
  const verdicts = await Promise.all(Array.from({ length: 5 }, () => b.reserve("c", 5)));
  assert.equal(seeds, 1);
  assert.deepEqual(verdicts.sort(), ["drop", "drop", "store", "store", "truncate"]);
});
await t("an already stored marker means drop after a restart", async () => {
  const b = new OutputBudget(async () => ({ bytes: 5, chunks: 1, capped: true }));
  assert.equal(await b.reserve("c", 1), "drop");
});
await t("a refund makes room again", async () => {
  const b = new OutputBudget(empty, { bytes: 10, chunks: 10 });
  assert.equal(await b.reserve("c", 10), "store");
  b.refund("c", 10);
  assert.equal(await b.reserve("c", 10), "store");
});
await t("a failed seed is retried on the next chunk", async () => {
  let calls = 0;
  const b = new OutputBudget(async () => { if (++calls === 1) throw new Error("db down"); return { bytes: 0, chunks: 0, capped: false }; });
  await assert.rejects(b.reserve("c", 1));
  assert.equal(await b.reserve("c", 1), "store");
});
await t("old commands are forgotten past maxTracked", async () => {
  let seeds = 0;
  const b = new OutputBudget(async () => { seeds++; return { bytes: 0, chunks: 0, capped: false }; }, { bytes: 10, chunks: 10 }, 2);
  await b.reserve("a", 1); await b.reserve("b", 1); await b.reserve("c", 1);
  await b.reserve("a", 1);
  assert.equal(seeds, 4);
});
console.log(`\n✓ ${n} passed`);
