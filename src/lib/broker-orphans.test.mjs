// node --experimental-strip-types src/lib/broker-orphans.test.mjs
import assert from "node:assert/strict";
import { decideOrphanRemoval } from "./broker-orphans.ts";

const decide = (orphans, previous = [], brokerDeviceClients = 100, knownCredentials = 100) =>
  decideOrphanRemoval({ orphans, previous: new Set(previous), brokerDeviceClients, knownCredentials });

let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`  ✓ ${name}`); };

t("nothing to do without orphans", () => {
  assert.deepEqual(decide([]), { action: "none" });
});
t("a first sighting only waits", () => {
  assert.deepEqual(decide(["dev-a"]), { action: "wait", pending: ["dev-a"] });
});
t("a second consecutive sighting removes", () => {
  assert.deepEqual(decide(["dev-a", "dev-b"], ["dev-a"]), { action: "remove", remove: ["dev-a"], pending: ["dev-b"] });
});
t("an orphan that came back into the database is not removed", () => {
  assert.deepEqual(decide(["dev-b"], ["dev-a"]), { action: "wait", pending: ["dev-b"] });
});
t("an empty database refuses, however few orphans", () => {
  const d = decide(["dev-a"], ["dev-a"], 1, 0);
  assert.equal(d.action, "refuse");
  assert.match(d.reason, /DATABASE_URL/);
});
t("a handful of orphans is fine even on a small broker", () => {
  const ten = Array.from({ length: 10 }, (_, i) => `dev-${i}`);
  assert.equal(decide(ten, ten, 12, 2).action, "remove");
});
t("many orphans relative to the fleet refuse", () => {
  const many = Array.from({ length: 30 }, (_, i) => `dev-${i}`);
  const d = decide(many, many, 100, 70);
  assert.equal(d.action, "refuse");
  assert.match(d.reason, /30 of 100/);
});
t("many orphans on a large fleet are still removed", () => {
  const some = Array.from({ length: 20 }, (_, i) => `dev-${i}`);
  assert.equal(decide(some, some, 1000, 980).action, "remove");
});

console.log(`\n✓ ${n} passed`);
