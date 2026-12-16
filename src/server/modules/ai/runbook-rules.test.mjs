// Runbook content rules: normalisation, partial updates, change detection,
// stale drafts and the review diff.
//
// Run with: node --experimental-strip-types src/server/modules/ai/runbook-rules.test.mjs
import assert from "node:assert";
import {
  changedFields,
  draftBaseCheck,
  lineDiff,
  mergeUpdate,
  normaliseRunbook,
  normaliseTags,
  renderRunbook,
  RUNBOOK_LIMITS,
} from "./runbook-rules.ts";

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

const good = { title: "  Disk   nearly full ", whenToUse: "DISK alert\n fires", steps: "1. Check df -h  \r\n2. Find big dirs\n\n\n\n\n3. Rotate logs", tags: ["Disk", "disk", "Log Rotation", "!!"], scriptIds: ["s1", "s1"] };

check("normalises whitespace, tags and script ids", () => {
  const r = normaliseRunbook(good);
  assert.equal(r.ok, true);
  assert.equal(r.value.title, "Disk nearly full");
  assert.equal(r.value.whenToUse, "DISK alert fires");
  assert.equal(r.value.steps, "1. Check df -h\n2. Find big dirs\n\n\n3. Rotate logs");
  assert.deepEqual(r.value.tags, ["disk", "log-rotation"]);
  assert.deepEqual(r.value.scriptIds, ["s1"]);
});

check("rejects empty or oversized fields", () => {
  assert.equal(normaliseRunbook({ ...good, title: "ab" }).ok, false);
  assert.equal(normaliseRunbook({ ...good, whenToUse: "  " }).ok, false);
  assert.equal(normaliseRunbook({ ...good, steps: "short" }).ok, false);
  assert.equal(normaliseRunbook({ ...good, steps: "x".repeat(RUNBOOK_LIMITS.steps + 1) }).ok, false);
  assert.equal(normaliseRunbook({ ...good, scriptIds: Array.from({ length: 11 }, (_, i) => `s${i}`) }).ok, false);
});

check("tags are capped at the limit", () => {
  assert.equal(normaliseTags(Array.from({ length: 20 }, (_, i) => `t${i}`)).length, RUNBOOK_LIMITS.tags);
  assert.equal(normaliseTags(["x".repeat(100)])[0].length, RUNBOOK_LIMITS.tagLength);
});

const current = { title: "Disk nearly full", whenToUse: "DISK alert", steps: "1. df -h\n2. du", tags: ["disk", "logs"], scriptIds: ["a"] };

check("a partial update keeps omitted fields", () => {
  const m = mergeUpdate(current, { steps: "1. df -h\n2. du -sh /var/*" });
  assert.equal(m.title, current.title);
  assert.deepEqual(m.tags, current.tags);
  assert.equal(m.steps, "1. df -h\n2. du -sh /var/*");
});

check("changes are detected per field; tag order does not count", () => {
  assert.deepEqual(changedFields(current, { ...current, tags: ["logs", "disk"] }), []);
  assert.deepEqual(changedFields(current, { ...current, steps: "x", scriptIds: [] }), ["steps", "scriptIds"]);
});

check("a draft against an older version is refused; new runbooks have no base", () => {
  assert.equal(draftBaseCheck(3, 3).ok, true);
  assert.equal(draftBaseCheck(null, 7).ok, true);
  const stale = draftBaseCheck(2, 3);
  assert.equal(stale.ok, false);
  assert.match(stale.error, /version 2.*version 3/);
});

check("line diff marks additions and removals in order", () => {
  const d = lineDiff("a\nb\nc", "a\nB\nc\nd");
  assert.deepEqual(d.map((l) => `${l.op}${l.text}`), [" a", "-b", "+B", " c", "+d"]);
  assert.deepEqual(lineDiff("", "x"), [{ op: "+", text: "x" }]);
  assert.deepEqual(lineDiff("same", "same"), [{ op: " ", text: "same" }]);
});

check("line diff degrades safely past its bound", () => {
  const big = Array.from({ length: 500 }, (_, i) => `l${i}`).join("\n");
  const d = lineDiff(big, `${big}\nmore`, 400);
  assert.equal(d.filter((l) => l.op === "-").length, 500);
  assert.equal(d.filter((l) => l.op === "+").length, 501);
});

check("rendered runbook carries provenance and linked scripts", () => {
  const text = renderRunbook({ ...current, version: 4 }, { scripts: ["cleanup.sh"], provenance: "written by a@b" });
  assert.match(text, /version: 4 \(written by a@b\)/);
  assert.match(text, /linked saved scripts: cleanup.sh/);
  assert.match(text, /steps:\n1\. df -h/);
});

if (failures) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("\nall passed");
