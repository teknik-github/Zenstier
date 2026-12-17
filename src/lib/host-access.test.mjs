// SSH key / account management: validation and script generation.
//
// Run with: node --experimental-strip-types src/lib/host-access.test.mjs
//
// The scripts run in a real /bin/sh, bash and (when installed) busybox sh
// with busybox tools only, the way the agent runs a command (`sh -c`, stdin
// closed, clean env), against authorized_keys files in temporary
// directories. When the tests run as root they also cover the paths that
// switch identity (setpriv) and keep another account's owner and mode.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  chownSync,
  existsSync,
  lchownSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  blobKeyType,
  buildHostAccessScript,
  buildHostAccessScripts,
  defaultKeysFile,
  hostAccessOpSchema,
  isSafePath,
  parsePublicKey,
  renderOptions,
  usernameSchema,
  MAX_SCRIPT_LENGTH,
} from "./host-access.ts";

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

// Real keys from ssh-keygen.
const ED = "AAAAC3NzaC1lZDI1NTE5AAAAIMYeisoFuPggqC5jhsUsJzCMATxJNCaSI+2tHgCivybp";
const RSA =
  "AAAAB3NzaC1yc2EAAAADAQABAAABAQCygeBioIM7MTKfJNApSYRFn/5E/qymq0VMmu3PCuGwnNajEG9UitRJOPiAT267u42HpesJGWok8AuYQ+H94u2XKIOD/QB+3CqY0i5pG8qNa4VldhHlijD4rIsVT8dxJAJm72StL2mF0NKWBrF4woiWMmM5nsJvghHSYXxRPb+9V9uACJnfbU4vam50IJ/eAVtMpxDKEGeI7GMlJCDMq/+LNx+atSxWJolRVmTIYT1mnk32nt2FrLhN8HzvPJkUYN4ZGbjLoWfUr1PO3piO1ds5J5z3pVdsIciGZXqVSYYQr82ZDjDnyPn8ACiUXav5UeZX4FHImPOXGWWayAWr/0VT";
const EC =
  "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAUws1JP+EMa1Qd3AMjN8qKzXy8WQ657MbLILlnoCu4vjT2BBoHysu/qrzLCqlRxAXyla1Gef88f3NR3tZFLVOo=";

const ROOT = process.getuid?.() === 0;
const UID = process.getuid?.() ?? 1000;
const GID = process.getgid?.() ?? 1000;

// ── Shells ───────────────────────────────────────────────────────────────────

const BUSYBOX = ["/usr/bin/busybox", "/bin/busybox"].find(existsSync);
const BB_TOOLS = ["sh", "awk", "stat", "mktemp", "wc", "cut", "id", "mv", "chmod", "chown", "mkdir", "rm", "cat", "printf", "su", "passwd"];

function busyboxBin() {
  const dir = mkdtempSync(join(tmpdir(), "zs-ha-bb-"));
  for (const t of BB_TOOLS) symlinkSync(BUSYBOX, join(dir, t));
  return dir;
}

const SHELLS = [
  { name: "sh", argv: ["/bin/sh"], path: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" },
  ...(existsSync("/bin/bash") ? [{ name: "bash", argv: ["/bin/bash"], path: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" }] : []),
  ...(BUSYBOX ? [{ name: "busybox", argv: [BUSYBOX, "sh"], path: busyboxBin() }] : []),
];

function run(shell, script, extraPath = "") {
  const r = spawnSync(shell.argv[0], [...shell.argv.slice(1), "-c", script], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: { PATH: extraPath ? `${extraPath}:${shell.path}` : shell.path, HOME: "/nonexistent" },
    timeout: 20_000,
  });
  return { code: r.status, out: r.stdout, err: r.stderr, signal: r.signal };
}

// ── Sandbox ──────────────────────────────────────────────────────────────────

/**
 * A home for "alice" with the given uid, a passwd file naming it, and the
 * default keys path. Owned by the test process unless chowned.
 */
function sandbox({ uid = UID, gid = GID, user = "alice" } = {}) {
  const root = mkdtempSync(join(tmpdir(), "zs-ha-"));
  chmodSync(root, 0o755);
  const home = join(root, "home", user);
  mkdirSync(home, { recursive: true, mode: 0o755 });
  chmodSync(join(root, "home"), 0o755);
  chmodSync(home, 0o750);
  const passwd = join(root, "passwd");
  writeFileSync(passwd, `root:x:0:0:root:/root:/bin/sh\n${user}:x:${uid}:${gid}::${home}:/bin/sh\n`);
  if (uid !== UID) chownSync(home, uid, gid);
  return { root, home, passwd, user, keys: join(home, ".ssh", "authorized_keys") };
}

function writeKeys(sb, content, mode = 0o600) {
  mkdirSync(join(sb.home, ".ssh"), { recursive: true, mode: 0o700 });
  writeFileSync(sb.keys, content);
  chmodSync(sb.keys, mode);
}

function addOp(sb, extra = {}) {
  return hostAccessOpSchema.parse({
    op: "key_add",
    user: sb.user,
    home: sb.home,
    file: sb.keys,
    keyType: "ssh-ed25519",
    blob: ED,
    comment: "alice@laptop",
    ...extra,
  });
}

function removeOp(sb, extra = {}) {
  return hostAccessOpSchema.parse({
    op: "key_remove",
    keyType: "ssh-ed25519",
    blob: ED,
    targets: [{ user: sb.user, home: sb.home, files: [sb.keys] }],
    ...extra,
  });
}

function script(op, sb) {
  return buildHostAccessScript(op, { paths: { passwd: sb.passwd } }).script;
}

const mode = (p) => (statSync(p).mode & 0o7777).toString(8);

// ── Validation ───────────────────────────────────────────────────────────────

test("user names: shell metacharacters and option-like names are refused", () => {
  for (const bad of ["-rf", "a b", "a;b", "$(id)", "`id`", "root\n", "a'b", "", "1abc", "x".repeat(33), "../x"]) {
    assert.equal(usernameSchema.safeParse(bad).success, false, JSON.stringify(bad));
  }
  for (const ok of ["alice", "_svc", "a.b-c", "Bob_2"]) assert.equal(usernameSchema.safeParse(ok).success, true, ok);
});

test("paths: only plain absolute paths", () => {
  for (const bad of ["relative", "/a/../etc", "/a/./b", "//a", "/a//b", "/a/", "/a b", "/a\nb", "/a'b", "/a$b", "/", "/a/.."]) {
    assert.equal(isSafePath(bad), false, JSON.stringify(bad));
  }
  assert.equal(isSafePath("/home/alice/.ssh/authorized_keys"), true);
  assert.equal(isSafePath("/etc/ssh/keys/bob@x+1"), true);
});

test("key blobs must decode and name their own type", () => {
  assert.equal(blobKeyType(ED), "ssh-ed25519");
  assert.equal(blobKeyType(RSA), "ssh-rsa");
  assert.equal(blobKeyType(EC), "ecdsa-sha2-nistp256");
  for (const bad of ["", "AAAA", "!!!!", "AAAAC3NzaC1lZDI1NTE5AAAAIMYeisoFuPggqC5jhsUsJzCMATxJNCaSI+2tHgCivyb", "QUFB\n"]) {
    assert.equal(blobKeyType(bad), null, JSON.stringify(bad));
  }
  const mislabelled = hostAccessOpSchema.safeParse({
    op: "key_remove",
    keyType: "ssh-rsa",
    blob: ED,
    targets: [{ user: "a", home: "/home/a", files: ["/home/a/.ssh/authorized_keys"] }],
  });
  assert.equal(mislabelled.success, false);
});

test("pasted public keys", () => {
  const ok = parsePublicKey(`  ssh-ed25519 ${ED} alice@laptop (work)  `);
  assert.deepEqual(ok, { ok: true, key: { keyType: "ssh-ed25519", blob: ED, comment: "alice@laptop (work)" } });
  assert.equal(parsePublicKey(`ssh-rsa ${RSA}`).ok, true);
  for (const bad of [
    `no-pty ssh-ed25519 ${ED}`,
    `command="sh" ssh-ed25519 ${ED}`,
    `ssh-ed25519 ${ED} x\nssh-rsa ${RSA}`,
    `ssh-ed25519 ${ED} it's`,
    `ssh-ed25519 ${ED} $(touch /tmp/x)`,
    `ssh-ed25519 ${ED} a\`b`,
    `ssh-rsa ${ED}`,
    `ssh-dss ${ED}`,
    "ssh-ed25519",
    "",
  ]) {
    assert.equal(parsePublicKey(bad).ok, false, bad);
  }
});

test("options are rendered from validated values only", () => {
  const op = hostAccessOpSchema.parse({
    op: "key_add",
    user: "a",
    home: "/home/a",
    file: "/home/a/.ssh/authorized_keys",
    keyType: "ssh-ed25519",
    blob: ED,
    options: { from: ["10.0.0.0/8", "!192.0.2.1", "*.example.com"], restrict: true, noPty: true },
  });
  assert.equal(renderOptions(op.options), 'restrict,from="10.0.0.0/8,!192.0.2.1,*.example.com",no-pty');
  for (const from of ['a",command="sh', "a,b", "a b", "", "x".repeat(65)]) {
    const r = hostAccessOpSchema.safeParse({ ...op, options: { from: [from] } });
    assert.equal(r.success, false, from);
  }
  for (const comment of ["a'b", 'a"b', "a\\b", "a\nb", "$(id)", "a;b"]) {
    assert.equal(hostAccessOpSchema.safeParse({ ...op, comment }).success, false, comment);
  }
});

test("defaultKeysFile follows AuthorizedKeysFile and refuses odd results", () => {
  assert.equal(defaultKeysFile("bob", "/home/bob", 1001, undefined), "/home/bob/.ssh/authorized_keys");
  assert.equal(defaultKeysFile("bob", "/home/bob", 1001, ["/etc/ssh/keys/%u", ".ssh/authorized_keys"]), "/etc/ssh/keys/bob");
  assert.equal(defaultKeysFile("bob", "/home/bob", 1001, ["%h/../x", "none"]), null);
  assert.equal(defaultKeysFile("bob", "/", 1001, undefined), "/.ssh/authorized_keys");
});

test("scripts fit the command limit with the largest values", () => {
  // An 8192-bit RSA key is about 1,400 characters of base64.
  const blob = "AAAAB3NzaC1yc2EAAAADAQAB" + "A".repeat(1500 - 24);
  assert.equal(blob.length, 1500);
  const op = {
    op: "key_add",
    user: "u".repeat(32),
    home: "/" + "h".repeat(100),
    file: "/" + "h".repeat(100) + "/.ssh/authorized_keys",
    keyType: "ssh-rsa",
    blob,
    comment: "c".repeat(100),
    options: { from: Array(10).fill("f".repeat(64)), restrict: true, noPortForwarding: true, noAgentForwarding: true, noX11Forwarding: true, noPty: true },
  };
  assert.equal(hostAccessOpSchema.safeParse(op).success, true);
  assert.ok(buildHostAccessScript(op).script.length <= MAX_SCRIPT_LENGTH);
  const targets = Array.from({ length: 20 }, (_, i) => ({
    user: `user${i}`,
    home: `/home/user${i}`,
    files: [`/home/user${i}/.ssh/authorized_keys`, `/home/user${i}/.ssh/authorized_keys2`],
  }));
  const remove = { op: "key_remove", keyType: "ssh-rsa", blob, targets };
  assert.equal(hostAccessOpSchema.safeParse(remove).success, true);
  assert.throws(() => buildHostAccessScript(remove), /too long/);
  const parts = buildHostAccessScripts(remove);
  assert.ok(parts.length > 1);
  const lines = [];
  for (const p of parts) {
    assert.ok(p.script.length <= MAX_SCRIPT_LENGTH);
    lines.push(...p.script.split("\n").filter((l) => l.startsWith("target ")));
  }
  assert.equal(lines.length, 40);
  assert.equal(new Set(lines).size, 40);
});

// ── Running the scripts ──────────────────────────────────────────────────────

for (const sh of SHELLS) {
  test(`[${sh.name}] add creates ~/.ssh and the file with safe modes`, () => {
    const sb = sandbox();
    const r = run(sh, script(addOp(sb, { options: { from: ["10.0.0.0/8"], restrict: true } }), sb));
    assert.equal(r.code, 0, r.err);
    assert.equal(readFileSync(sb.keys, "utf8"), `restrict,from="10.0.0.0/8" ssh-ed25519 ${ED} alice@laptop\n`);
    assert.equal(mode(join(sb.home, ".ssh")), ROOT && UID === 0 ? "700" : "700");
    assert.equal(mode(sb.keys), "600");
    // Again: nothing changes.
    const again = run(sh, script(addOp(sb), sb));
    assert.equal(again.code, 0, again.err);
    assert.match(again.out, /already/);
    assert.equal(readFileSync(sb.keys, "utf8").split("\n").length, 2);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] add appends after a file without a trailing newline and keeps the mode`, () => {
    const sb = sandbox();
    writeKeys(sb, `ssh-rsa ${RSA} other`, 0o640);
    const r = run(sh, script(addOp(sb, { comment: "" }), sb));
    assert.equal(r.code, 0, r.err);
    assert.equal(readFileSync(sb.keys, "utf8"), `ssh-rsa ${RSA} other\nssh-ed25519 ${ED}\n`);
    assert.equal(mode(sb.keys), "640");
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] remove drops exactly the key's lines, however they are written`, () => {
    const sb = sandbox();
    const lines = [
      "# keys",
      `ssh-ed25519 ${ED} alice@laptop`,
      `ssh-rsa ${RSA} bob`,
      // The blob inside a quoted command of another key: must stay.
      `command="echo ${ED}" ssh-rsa ${RSA} decoy`,
      `from="10.0.0.0/8",command="echo \\"x y\\"" ssh-ed25519 ${ED} with options`,
      `  \tssh-ed25519 ${ED}\r`,
      `ecdsa-sha2-nistp256 ${EC}`,
      `ssh-ed25519 ${ED}x not the same blob`,
      "garbage line",
      `ssh-ed25519 ${ED} last, no newline`,
    ];
    writeKeys(sb, lines.join("\n"), 0o640);
    const r = run(sh, script(removeOp(sb), sb));
    assert.equal(r.code, 0, r.err + r.out);
    assert.match(r.out, /removed 4 line/);
    assert.equal(
      readFileSync(sb.keys, "utf8"),
      [lines[0], lines[2], lines[3], lines[6], lines[7], lines[8]].join("\n") + "\n",
    );
    assert.equal(mode(sb.keys), "640");
    // Gone now: exit 4, file untouched.
    const before = readFileSync(sb.keys, "utf8");
    const again = run(sh, script(removeOp(sb), sb));
    assert.equal(again.code, 4, again.err);
    assert.equal(readFileSync(sb.keys, "utf8"), before);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] remove across users and files reports each`, () => {
    const sb = sandbox();
    writeKeys(sb, `ssh-ed25519 ${ED}\n`);
    const op = removeOp(sb, {
      targets: [{ user: sb.user, home: sb.home, files: [sb.keys, `${sb.home}/.ssh/authorized_keys2`] }],
    });
    const r = run(sh, script(op, sb));
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /Removed from 1 file\(s\); 1 without the key; 0 failed/);
    assert.equal(readFileSync(sb.keys, "utf8"), "");
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] a symlinked keys file is refused and its target untouched`, () => {
    const sb = sandbox();
    mkdirSync(join(sb.home, ".ssh"), { mode: 0o700 });
    const target = join(sb.root, "shadow");
    writeFileSync(target, `ssh-ed25519 ${ED}\nroot:$6$secret:19000::::::\n`);
    symlinkSync(target, sb.keys);
    for (const op of [removeOp(sb), addOp(sb)]) {
      const r = run(sh, script(op, sb));
      assert.notEqual(r.code, 0);
      assert.match(r.err, /symlink/);
    }
    assert.equal(readFileSync(target, "utf8"), `ssh-ed25519 ${ED}\nroot:$6$secret:19000::::::\n`);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] a FIFO, a directory or a huge file is refused without hanging`, () => {
    const sb = sandbox();
    mkdirSync(join(sb.home, ".ssh"), { mode: 0o700 });
    spawnSync("mkfifo", [sb.keys]);
    let r = run(sh, script(removeOp(sb), sb));
    assert.notEqual(r.code, 0);
    assert.match(r.err, /not a regular file/);
    rmSync(sb.keys);
    mkdirSync(sb.keys);
    r = run(sh, script(addOp(sb), sb));
    assert.match(r.err, /not a regular file/);
    rmSync(sb.keys, { recursive: true });
    writeFileSync(sb.keys, `ssh-ed25519 ${ED}\n` + "#".repeat(1_100_000));
    r = run(sh, script(removeOp(sb), sb));
    assert.match(r.err, /larger than 1 MiB/);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] a directory writable by others is refused`, () => {
    const sb = sandbox();
    writeKeys(sb, `ssh-ed25519 ${ED}\n`);
    chmodSync(join(sb.home, ".ssh"), 0o777);
    const r = run(sh, script(removeOp(sb), sb));
    assert.equal(r.code, 1);
    assert.match(r.err, /writable by group or others/);
    assert.equal(readFileSync(sb.keys, "utf8"), `ssh-ed25519 ${ED}\n`);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] a changed home directory or unknown user is refused`, () => {
    const sb = sandbox();
    writeKeys(sb, `ssh-ed25519 ${ED}\n`);
    let r = run(sh, script(removeOp(sb, { targets: [{ user: sb.user, home: "/home/elsewhere", files: [sb.keys] }] }), sb));
    assert.equal(r.code, 1);
    assert.match(r.err, /refresh the inventory/);
    r = run(sh, script(removeOp(sb, { targets: [{ user: "nobody2", home: sb.home, files: [sb.keys] }] }), sb));
    assert.match(r.err, /does not exist/);
    r = run(sh, script(addOp(sb, { file: `${sb.home}/missing/authorized_keys` }), sb));
    assert.match(r.err, /does not exist/);
    assert.equal(readFileSync(sb.keys, "utf8"), `ssh-ed25519 ${ED}\n`);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] unvalidated hostile text still cannot escape its quotes`, () => {
    // The schemas refuse this; the builder must still treat it as data.
    const sb = sandbox();
    const marker = join(sb.root, "PWNED");
    const op = { ...addOp(sb), comment: `x'; touch ${marker}; echo '$(touch ${marker})\`touch ${marker}\`` };
    const r = run(sh, script(op, sb));
    assert.equal(r.code, 0, r.err);
    assert.equal(existsSync(marker), false);
    assert.ok(readFileSync(sb.keys, "utf8").includes(`$(touch ${marker})`));
    rmSync(sb.root, { recursive: true, force: true });
  });

  test(`[${sh.name}] lock and unlock call usermod and refuse uid 0`, () => {
    const sb = sandbox({ uid: 4242, gid: 4242 });
    const bin = mkdtempSync(join(tmpdir(), "zs-ha-bin-"));
    const log = join(bin, "calls.log");
    writeFileSync(
      join(bin, "usermod"),
      `#!/bin/sh\n{ printf 'usermod'; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\\n'; } >> ${log}\n`,
    );
    chmodSync(join(bin, "usermod"), 0o755);
    let r = run(sh, script(hostAccessOpSchema.parse({ op: "user_lock", user: sb.user, lock: true }), sb), bin);
    assert.equal(r.code, 0, r.err);
    r = run(sh, script(hostAccessOpSchema.parse({ op: "user_lock", user: sb.user, lock: false }), sb), bin);
    assert.equal(r.code, 0, r.err);
    assert.equal(
      readFileSync(log, "utf8"),
      `usermod [-L] [-e] [1] [${sb.user}]\nusermod [-e] [] [${sb.user}]\nusermod [-U] [${sb.user}]\n`,
    );
    r = run(sh, script(hostAccessOpSchema.parse({ op: "user_lock", user: "root", lock: true }), sb), bin);
    assert.equal(r.code, 3);
    assert.match(r.err, /uid 0/);
    rmSync(bin, { recursive: true, force: true });
    rmSync(sb.root, { recursive: true, force: true });
  });
}

// ── As root: identity switch and other owners ────────────────────────────────

if (ROOT && existsSync("/usr/bin/setpriv")) {
  const sh = SHELLS[0];
  const BOB = 47_123;

  test("[root] a user-controlled home is edited as that user, keeping owner and mode", () => {
    const sb = sandbox({ uid: BOB, gid: BOB });
    writeKeys(sb, `ssh-ed25519 ${ED} x\nssh-rsa ${RSA} y\n`, 0o640);
    chownSync(join(sb.home, ".ssh"), BOB, BOB);
    chownSync(sb.keys, BOB, BOB);
    const r = run(sh, script(removeOp(sb), sb));
    assert.equal(r.code, 0, r.err);
    const st = statSync(sb.keys);
    assert.equal(st.uid, BOB);
    assert.equal(st.gid, BOB);
    assert.equal(mode(sb.keys), "640");
    assert.equal(readFileSync(sb.keys, "utf8"), `ssh-rsa ${RSA} y\n`);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test("[root] add for a user creates ~/.ssh and the file as that user", () => {
    const sb = sandbox({ uid: BOB, gid: BOB });
    const r = run(sh, script(addOp(sb), sb));
    assert.equal(r.code, 0, r.err);
    assert.equal(statSync(join(sb.home, ".ssh")).uid, BOB);
    assert.equal(statSync(sb.keys).uid, BOB);
    assert.equal(mode(sb.keys), "600");
    rmSync(sb.root, { recursive: true, force: true });
  });

  test("[root] ~/.ssh symlinked into a root directory: the edit runs as the user and fails there", () => {
    const sb = sandbox({ uid: BOB, gid: BOB });
    const rootDir = join(sb.root, "etc-sudoers.d");
    mkdirSync(rootDir, { mode: 0o755 });
    symlinkSync(rootDir, join(sb.home, ".ssh"));
    lchownSync(join(sb.home, ".ssh"), BOB, BOB);
    const r = run(sh, script(addOp(sb), sb));
    assert.notEqual(r.code, 0);
    assert.equal(existsSync(join(rootDir, "authorized_keys")), false, "root wrote into a directory the user pointed at");
    rmSync(sb.root, { recursive: true, force: true });
  });

  test("[root] a keys file inside a hard link to a root file cannot be read through the user", () => {
    const sb = sandbox({ uid: BOB, gid: BOB });
    mkdirSync(join(sb.home, ".ssh"), { mode: 0o700 });
    chownSync(join(sb.home, ".ssh"), BOB, BOB);
    const secret = join(sb.home, ".ssh", "authorized_keys");
    // Stand-in for a root-only file the user linked in: root-owned, 0600.
    writeFileSync(secret, `ssh-ed25519 ${ED}\nsecret\n`);
    chmodSync(secret, 0o600);
    const r = run(sh, script(removeOp(sb), sb));
    assert.notEqual(r.code, 0);
    assert.equal(readFileSync(secret, "utf8"), `ssh-ed25519 ${ED}\nsecret\n`);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test("[root] a path controlled by a different account is refused", () => {
    const sb = sandbox({ uid: BOB, gid: BOB });
    writeKeys(sb, `ssh-ed25519 ${ED}\n`);
    chownSync(join(sb.home, ".ssh"), BOB + 1, BOB + 1);
    const r = run(sh, script(removeOp(sb), sb));
    assert.equal(r.code, 1);
    assert.match(r.err, /another account|controlled by uid/);
    rmSync(sb.root, { recursive: true, force: true });
  });

  test("[root] a root-controlled keys directory is edited as root, keeping the user's ownership", () => {
    const sb = sandbox({ uid: BOB, gid: BOB });
    const dir = join(sb.root, "keys");
    mkdirSync(dir, { mode: 0o755 });
    const file = join(dir, sb.user);
    writeFileSync(file, `ssh-ed25519 ${ED}\nssh-rsa ${RSA}\n`);
    chownSync(file, BOB, BOB);
    chmodSync(file, 0o644);
    let r = run(sh, script(removeOp(sb, { targets: [{ user: sb.user, home: sb.home, files: [file] }] }), sb));
    assert.equal(r.code, 0, r.err);
    assert.equal(statSync(file).uid, BOB);
    assert.equal(mode(file), "644");
    assert.equal(readFileSync(file, "utf8"), `ssh-rsa ${RSA}\n`);
    // A new file there is root-owned and world-readable, as sshd reads it as the user.
    const fresh = join(dir, "other");
    r = run(sh, script(addOp(sb, { file: fresh }), sb));
    assert.equal(r.code, 0, r.err);
    assert.equal(statSync(fresh).uid, 0);
    assert.equal(mode(fresh), "644");
    rmSync(sb.root, { recursive: true, force: true });
  });
}

console.log(`${passed} passed, ${failures} failed`);
if (failures) process.exit(1);
