// Host access diff: what counts as a change, and what must not.
//
// Run with: node --experimental-strip-types src/server/modules/host-access/diff.test.mjs
import assert from "node:assert/strict";
import { diffHostAccess, effectiveSudoUsers, principalLabel, userAlertWorthy } from "./diff.ts";

let failures = 0;
let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
  } catch (err) {
    failures++;
    console.error(`FAIL ${name}\n  ${err.stack ?? err.message}`);
  }
}

const FP_A = "SHA256:" + "A".repeat(43);
const FP_B = "SHA256:" + "B".repeat(43);

function user(name, o = {}) {
  return { name, uid: 1000, gid: 1000, home: `/home/${name}`, shell: "/bin/bash", login: true, groups: [], ...o };
}
function key(u, fp, o = {}) {
  return { user: u, file: `/home/${u}/.ssh/authorized_keys`, line: 1, type: "ssh-ed25519", fingerprint: fp, blob: "AAAA", comment: "c", options: [], ...o };
}
function report(o = {}) {
  return {
    users: [user("root", { uid: 0, home: "/root" }), user("alice")],
    users_total: 2,
    shadow_readable: true,
    groups: [{ name: "sudo", gid: 27, members: ["alice"] }],
    keys: [key("alice", FP_A)],
    sudo: {
      files: ["/etc/sudoers"],
      rules: [],
      principals: [
        { kind: "user", name: "root", all_commands: true },
        { kind: "group", name: "sudo", all_commands: true },
      ],
    },
    ...o,
  };
}
const kinds = (events) => events.map((e) => `${e.kind}:${e.user ?? e.principal}${e.via ? ` via ${e.via}` : ""}`).sort();

test("first report is the baseline", () => {
  assert.deepEqual(diffHostAccess(null, report()), []);
});

test("identical reports yield nothing", () => {
  assert.deepEqual(diffHostAccess(report(), report()), []);
});

test("a key added and one removed", () => {
  const next = report({ keys: [key("alice", FP_B, { comment: "new laptop", options: ["no-pty"] })] });
  const ev = diffHostAccess(report(), next);
  assert.deepEqual(kinds(ev), ["key_added:alice", "key_removed:alice"]);
  const added = ev.find((e) => e.kind === "key_added");
  assert.equal(added.fingerprint, FP_B);
  assert.equal(added.comment, "new laptop");
  assert.deepEqual(added.options, ["no-pty"]);
});

test("a key moving between an account's files is not a change", () => {
  const next = report({ keys: [key("alice", FP_A, { file: "/home/alice/.ssh/authorized_keys2", line: 7 })] });
  assert.deepEqual(diffHostAccess(report(), next), []);
});

test("the same key on another account is a change", () => {
  const next = report({ keys: [key("alice", FP_A), key("root", FP_A, { file: "/root/.ssh/authorized_keys" })] });
  assert.deepEqual(kinds(diffHostAccess(report(), next)), ["key_added:root"]);
});

test("unreadable keys are not compared, in either direction", () => {
  const unreadable = report({
    users: [user("root", { uid: 0 }), user("alice", { keys_error: "permission denied" })],
    keys: [],
  });
  assert.deepEqual(diffHostAccess(report(), unreadable), []);
  assert.deepEqual(diffHostAccess(unreadable, report()), []);
  const truncated = report({ keys_truncated: true, keys: [] });
  assert.deepEqual(diffHostAccess(report(), truncated), []);
  assert.deepEqual(diffHostAccess(truncated, report({ keys: [key("alice", FP_B)] })), []);
});

test("a new account with keys: account and key both reported", () => {
  const next = report({
    users: [...report().users, user("mallory", { uid: 0 })],
    keys: [key("alice", FP_A), key("mallory", FP_B)],
  });
  const ev = diffHostAccess(report(), next);
  assert.deepEqual(kinds(ev), ["key_added:mallory", "user_added:mallory"]);
  assert.equal(userAlertWorthy(ev.find((e) => e.kind === "user_added")), true);
  assert.equal(userAlertWorthy({ kind: "user_added", user: "svc", uid: 999, login: false, shell: "/usr/sbin/nologin" }), false);
});

test("accounts are not compared when passwd was unreadable or truncated", () => {
  const broken = report({ users: [], errors: { passwd: "permission denied" } });
  assert.deepEqual(kinds(diffHostAccess(report(), broken)).filter((k) => k.startsWith("user_")), []);
  assert.deepEqual(kinds(diffHostAccess(broken, report())).filter((k) => k.startsWith("user_")), []);
  const truncated = report({ users: [user("root", { uid: 0 })], users_truncated: true });
  assert.deepEqual(kinds(diffHostAccess(report(), truncated)).filter((k) => k.startsWith("user_")), []);
});

test("sudo: a direct grant, a group member and a new group principal", () => {
  const next = report({
    groups: [
      { name: "sudo", gid: 27, members: ["alice", "bob"] },
      { name: "devs", gid: 1500, members: ["carol"] },
    ],
    sudo: {
      files: [],
      rules: [],
      principals: [
        ...report().sudo.principals,
        { kind: "user", name: "deploy", nopasswd: true },
        { kind: "group", name: "devs", all_commands: true },
        { kind: "all", name: "ALL", nopasswd: true },
      ],
    },
  });
  const ev = diffHostAccess(report(), next);
  assert.deepEqual(kinds(ev), [
    "sudo_granted:%devs",
    "sudo_granted:ALL",
    "sudo_granted:bob via %sudo",
    "sudo_granted:carol via %devs",
    "sudo_granted:deploy",
  ]);
  assert.equal(ev.find((e) => e.principal === "deploy").nopasswd, true);
  // And back.
  assert.deepEqual(
    kinds(diffHostAccess(next, report())),
    ["sudo_revoked:%devs", "sudo_revoked:ALL", "sudo_revoked:bob via %sudo", "sudo_revoked:carol via %devs", "sudo_revoked:deploy"],
  );
});

test("sudo is not compared when sudoers was unreadable; group members not when /etc/group was", () => {
  const broken = report({ sudo: { files: [], rules: [], principals: [] }, errors: { sudoers: "permission denied" } });
  assert.deepEqual(diffHostAccess(report(), broken), []);
  assert.deepEqual(diffHostAccess(broken, report()), []);
  const noGroups = report({ groups: [], errors: { group: "permission denied" } });
  assert.deepEqual(diffHostAccess(report(), noGroups), []);
  const more = report({
    groups: [],
    errors: { group: "permission denied" },
    sudo: { files: [], rules: [], principals: [...report().sudo.principals, { kind: "user", name: "eve" }] },
  });
  assert.deepEqual(kinds(diffHostAccess(report(), more)), ["sudo_granted:eve"]);
});

test("sudo installed after the baseline: its principals are new", () => {
  const before = report({ sudo: undefined });
  assert.deepEqual(kinds(diffHostAccess(before, report())), ["sudo_granted:%sudo", "sudo_granted:alice via %sudo", "sudo_granted:root"]);
});

test("effective sudo users and labels", () => {
  const h = report({
    users: [...report().users, user("svc", { uid: 1005 })],
    groups: [{ name: "sudo", gid: 27, members: ["alice"] }, { name: "wheel", gid: 10, members: ["zed"] }],
    sudo: {
      files: [],
      rules: [],
      principals: [
        { kind: "uid", name: "1005" },
        { kind: "group", name: "#27", nopasswd: true },
        { kind: "user", name: "alice", all_commands: true },
      ],
    },
  });
  const eff = effectiveSudoUsers(h);
  assert.deepEqual([...eff.keys()].sort(), ["alice", "svc"]);
  // A direct grant wins over the group as the "via".
  assert.equal(eff.get("alice").via, undefined);
  assert.equal(eff.get("alice").nopasswd, true);
  assert.equal(principalLabel({ kind: "nonunix_group", name: "Domain Admins" }), "%:Domain Admins");
  assert.equal(principalLabel({ kind: "netgroup", name: "ops" }), "+ops");
});

console.log(`${passed} passed, ${failures} failed`);
if (failures) process.exit(1);
