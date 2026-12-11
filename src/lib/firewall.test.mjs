// Firewall/fail2ban validation and script generation.
//
// Run with: node --experimental-strip-types src/lib/firewall.test.mjs
//
// The scripts run in a real /bin/sh (and bash when installed) the way the
// agent runs a command (`sh -c <command>`, stdin closed, clean env), against
// stub `ufw`, `fail2ban-client`, `systemd-run`, `systemctl` and `logger`
// that record their argv. So the tests check what each tool would receive,
// one argument at a time, rather than the shape of the quoting.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  applyManagedChange,
  buildFirewallScript,
  cidrContains,
  firewallOpSchema,
  managedFromReport,
  parseAddress,
  parsePortSpec,
  portSpecCovers,
  renderManagedFile,
} from "./firewall.ts";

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

const SHELLS = ["/bin/sh", ...(existsSync("/bin/bash") ? ["/bin/bash"] : [])];

// ── Sandbox ──────────────────────────────────────────────────────────────────

function sandbox() {
  const root = mkdtempSync(join(tmpdir(), "zs-fw-"));
  const bin = join(root, "bin");
  const log = join(root, "calls.log");
  mkdirSync(bin);
  const paths = {
    ufwDir: join(root, "etc/ufw"),
    ufwDefaults: join(root, "etc/default/ufw"),
    rollbackDir: join(root, "var/lib/zenstier/firewall/rollback"),
    fail2banJailD: join(root, "etc/fail2ban/jail.d"),
  };
  mkdirSync(paths.ufwDir, { recursive: true });
  mkdirSync(join(root, "etc/default"), { recursive: true });
  writeFileSync(join(paths.ufwDir, "user.rules"), "*filter\n### RULES ###\n### END RULES ###\nCOMMIT\n");
  writeFileSync(join(paths.ufwDir, "user6.rules"), "*filter\n### RULES ###\n### END RULES ###\nCOMMIT\n");
  writeFileSync(join(paths.ufwDir, "ufw.conf"), "ENABLED=no\nLOGLEVEL=low\n");
  writeFileSync(paths.ufwDefaults, 'DEFAULT_INPUT_POLICY="DROP"\n');
  // Each stub logs "name [arg1] [arg2] ...", one call per line. A stub exits
  // with $ZS_FAIL_<NAME> when set, to simulate a failing tool.
  for (const name of ["ufw", "fail2ban-client", "systemd-run", "systemctl", "logger"]) {
    const env = `ZS_FAIL_${name.replace(/-/g, "_").toUpperCase()}`;
    const file = join(bin, name);
    writeFileSync(
      file,
      `#!/bin/sh
{ printf '%s' ${JSON.stringify(name)}; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\\n'; } >> "$ZS_LOG"
if [ -n "\${${env}:-}" ]; then echo "${name} failed" >&2; exit "\${${env}}"; fi
# Like ufw, report a delete; ZS_NOMATCH makes it find nothing to delete.
case " $* " in *" delete "*) if [ -n "\${ZS_NOMATCH:-}" ]; then echo "Could not delete non-existent rule"; else echo "Rule deleted"; fi ;; esac
exit 0
`,
    );
    chmodSync(file, 0o755);
  }
  return {
    root,
    paths,
    calls: () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean) : []),
    reset: () => rmSync(log, { force: true }),
    run(script, shell = "/bin/sh", extraEnv = {}) {
      const r = spawnSync(shell, ["-c", script], {
        env: { PATH: `${bin}:/usr/local/bin:/usr/bin:/bin`, ZS_LOG: log, ...extraEnv },
        stdio: ["ignore", "pipe", "pipe"],
        encoding: "utf8",
        cwd: root,
        timeout: 20_000,
      });
      return { code: r.status, stdout: r.stdout, stderr: r.stderr };
    },
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  };
}

function op(input) {
  const parsed = firewallOpSchema.safeParse(input);
  if (!parsed.success) throw new Error(`schema rejected ${JSON.stringify(input)}: ${parsed.error.issues[0]?.message}`);
  return parsed.data;
}

function rejects(input, why) {
  const parsed = firewallOpSchema.safeParse(input);
  assert.equal(parsed.success, false, `should reject (${why}): ${JSON.stringify(input)}`);
}

// ── Address and port parsing ─────────────────────────────────────────────────

test("addresses", () => {
  for (const ok of ["203.0.113.7", "203.0.113.0/24", "0.0.0.0/0", "::1", "::", "2001:db8::/32", "fe80::1", "::ffff:192.0.2.1", "2001:db8:0:0:0:0:0:1"]) {
    assert.ok(parseAddress(ok), ok);
  }
  for (const bad of ["", "1.2.3", "1.2.3.4.5", "01.2.3.4", "256.1.1.1", "1.2.3.4/33", "1.2.3.4/", "1.2.3.4/024", "::1%eth0", "2001:db8:::1", "1:2:3:4:5:6:7:8:9", "1.2.3.4 ", "a.b.c.d", "1.2.3.4;id", "$(id)", "2001:db8::/129", ":::", "1::2::3"]) {
    assert.equal(parseAddress(bad), null, bad);
  }
  const net = parseAddress("203.0.113.0/24");
  assert.ok(cidrContains(net, parseAddress("203.0.113.9")));
  assert.ok(cidrContains(net, parseAddress("203.0.113.128/25")));
  assert.ok(!cidrContains(net, parseAddress("203.0.114.1")));
  assert.ok(!cidrContains(net, parseAddress("203.0.0.0/16")));
  assert.ok(cidrContains(parseAddress("2001:db8::/32"), parseAddress("2001:db8:1::5")));
  assert.ok(!cidrContains(parseAddress("2001:db8::/32"), parseAddress("2001:db9::5")));
  assert.ok(!cidrContains(net, parseAddress("::ffff:203.0.113.9")), "v4 and v6 never contain each other");
});

test("ports", () => {
  for (const ok of ["22", "8000:8100", "80,443", "1:65535", "80,443,8000:8100"]) assert.ok(parsePortSpec(ok), ok);
  for (const bad of ["", "0", "65536", "22:21", "22:22", "022", "22;id", "22 ", "a", "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16", "1:2,3:4,5:6,7:8,9:10,11:12,13:14,15:16"]) {
    assert.equal(parsePortSpec(bad), null, bad);
  }
  assert.ok(portSpecCovers("20:30", 22));
  assert.ok(portSpecCovers("80,22", 22));
  assert.ok(portSpecCovers("", 22));
  assert.ok(!portSpecCovers("2222", 22));
});

// ── Hostile input is rejected before any script exists ───────────────────────

const HOSTILE = [
  "'; touch pwned; '",
  "$(touch pwned)",
  "`touch pwned`",
  "a\nb",
  "x\\y",
  '"q"',
  "a;b",
  "a|b",
  "a&b",
  "a>b",
  "a\0b",
];

test("schemas reject hostile values", () => {
  for (const h of HOSTILE) {
    rejects({ op: "ufw_rule_add", action: "allow", port: "22", from: h }, "from");
    rejects({ op: "ufw_rule_add", action: "allow", port: h }, "port");
    rejects({ op: "ufw_rule_add", action: "allow", port: "22", comment: h }, "comment");
    rejects({ op: "ufw_rule_add", action: "allow", app: h }, "app");
    rejects({ op: "f2b_ban", jail: h, ip: "203.0.113.7" }, "jail");
    rejects({ op: "f2b_ban", jail: "sshd", ip: h }, "ip");
    rejects({ op: "f2b_ignore_add", address: h }, "ignoreip");
    rejects({ op: "ufw_keep", rollbackId: h }, "rollback id");
    rejects({ op: "ufw_enable", sshFrom: h }, "ssh source");
    rejects(
      { op: "ufw_rule_delete", rule: { action: "allow", direction: "in", proto: "tcp", port: "22", from: "any", to: "any", interface: h } },
      "interface",
    );
  }
  rejects({ op: "ufw_rule_add", action: "accept", port: "22" }, "action");
  rejects({ op: "ufw_rule_add", action: "allow", port: "22", proto: "icmp" }, "proto");
  rejects({ op: "ufw_rule_add", action: "allow", port: "8000:8100", proto: "any" }, "range needs proto");
  rejects({ op: "ufw_rule_add", action: "allow", port: "22", app: "OpenSSH" }, "port and app");
  rejects({ op: "ufw_rule_add", action: "allow" }, "everything from anywhere");
  rejects({ op: "ufw_rule_add", action: "allow", port: "22", from: "203.0.113.0/24", to: "::1" }, "mixed families");
  rejects({ op: "ufw_rule_add", action: "limit", direction: "out", port: "22" }, "limit out");
  rejects({ op: "ufw_default", direction: "outgoing", policy: "deny", rollbackMinutes: 5 }, "outgoing deny needs ack");
  rejects({ op: "ufw_default", direction: "outgoing", policy: "deny", acknowledgeAgentRisk: true }, "outgoing deny needs rollback");
  rejects({ op: "ufw_default", direction: "incoming", policy: "deny", rollbackMinutes: 0 }, "rollback 0");
  rejects({ op: "ufw_default", direction: "incoming", policy: "deny", rollbackMinutes: 61 }, "rollback 61");
  rejects({ op: "f2b_ban", jail: "sshd", ip: "203.0.113.0/24" }, "ban a CIDR");
  rejects({ op: "f2b_jail", jail: "sshd", enabled: true, maxretry: 0, findtime: 600, bantime: 600 }, "maxretry 0");
  rejects({ op: "f2b_jail", jail: "sshd", enabled: true, maxretry: 5, findtime: 10, bantime: 600 }, "findtime 10");
  rejects({ op: "f2b_jail", jail: "../etc", enabled: true, maxretry: 5, findtime: 600, bantime: 600 }, "jail path");
  rejects({ op: "install", package: "nmap" }, "install anything");
  rejects({ op: "rm -rf" }, "unknown op");
});

// ── ufw rules ────────────────────────────────────────────────────────────────

function runOk(sb, script, shell) {
  const r = sb.run(script, shell);
  assert.equal(r.code, 0, `exit ${r.code}\nstdout: ${r.stdout}\nstderr: ${r.stderr}\nscript:\n${script}`);
  return r;
}

for (const shell of SHELLS) {
  test(`${shell}: add rule from a source, with spaces and specials in safe fields`, () => {
    const sb = sandbox();
    try {
      const cases = [
        [
          { op: "ufw_rule_add", action: "allow", port: "22", proto: "tcp", from: "203.0.113.0/24", comment: "office (HQ) #1" },
          "ufw [allow] [in] [proto] [tcp] [from] [203.0.113.0/24] [to] [any] [port] [22] [comment] [office (HQ) #1]",
        ],
        [
          { op: "ufw_rule_add", action: "limit", port: "2222", proto: "tcp" },
          "ufw [limit] [in] [proto] [tcp] [from] [any] [to] [any] [port] [2222]",
        ],
        [
          { op: "ufw_rule_add", action: "allow", app: "Nginx Full", from: "2001:db8::/32", prepend: true },
          "ufw [prepend] [allow] [in] [from] [2001:db8::/32] [to] [any] [app] [Nginx Full]",
        ],
        [
          { op: "ufw_rule_add", action: "deny", port: "8000:8100", proto: "udp", from: "198.51.100.7" },
          "ufw [deny] [in] [proto] [udp] [from] [198.51.100.7] [to] [any] [port] [8000:8100]",
        ],
        [
          { op: "ufw_rule_add", action: "allow", proto: "any", from: "198.51.100.7" },
          "ufw [allow] [in] [from] [198.51.100.7] [to] [any]",
        ],
        [
          { op: "ufw_rule_add", action: "reject", direction: "out", port: "25", proto: "tcp", to: "192.0.2.0/24" },
          "ufw [reject] [out] [proto] [tcp] [from] [any] [to] [192.0.2.0/24] [port] [25]",
        ],
      ];
      for (const [input, expected] of cases) {
        sb.reset();
        runOk(sb, buildFirewallScript(op(input), { paths: sb.paths }).script, shell);
        assert.deepEqual(sb.calls(), [expected]);
      }
      assert.ok(!existsSync(join(sb.root, "pwned")));
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: delete by spec, including routed rules and app profiles`, () => {
    const sb = sandbox();
    try {
      const cases = [
        [
          { action: "allow", direction: "in", proto: "tcp", port: "22", from: "203.0.113.0/24", to: "any" },
          "ufw [delete] [allow] [in] [proto] [tcp] [from] [203.0.113.0/24] [to] [any] [port] [22]",
        ],
        [
          { action: "allow", direction: "in", proto: "tcp", port: "80,443", app: "Nginx Full", from: "any", to: "any" },
          "ufw [delete] [allow] [in] [from] [any] [to] [any] [app] [Nginx Full]",
        ],
        [
          { action: "allow", direction: "fwd", proto: "any", from: "10.0.0.0/8", to: "any", interface: "eth0", interface_out: "wg0" },
          "ufw [route] [delete] [allow] [in] [on] [eth0] [out] [on] [wg0] [from] [10.0.0.0/8] [to] [any]",
        ],
        [
          { action: "deny", direction: "out", log: "log", proto: "udp", port: "53", from: "any", to: "1.1.1.1", interface: "eth0" },
          "ufw [delete] [deny] [out] [on] [eth0] [log] [proto] [udp] [from] [any] [to] [1.1.1.1] [port] [53]",
        ],
        [
          { action: "limit", direction: "in", proto: "tcp", port: "22", from: "any", to: "any", v6: true },
          "ufw [delete] [limit] [in] [proto] [tcp] [from] [any] [to] [any] [port] [22]",
        ],
      ];
      for (const [rule, expected] of cases) {
        sb.reset();
        runOk(sb, buildFirewallScript(op({ op: "ufw_rule_delete", rule }), { paths: sb.paths }).script, shell);
        assert.deepEqual(sb.calls(), [expected]);
      }
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: deleting a rule that is not there fails`, () => {
    const sb = sandbox();
    try {
      const rule = { action: "allow", direction: "in", proto: "tcp", port: "9999", from: "any", to: "any" };
      const r = sb.run(buildFirewallScript(op({ op: "ufw_rule_delete", rule }), { paths: sb.paths }).script, shell, { ZS_NOMATCH: "1" });
      assert.equal(r.code, 1);
      assert.match(r.stderr, /No rule matched/);
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: defaults, logging, reload, disable`, () => {
    const sb = sandbox();
    try {
      runOk(sb, buildFirewallScript(op({ op: "ufw_default", direction: "incoming", policy: "deny" }), { paths: sb.paths }).script, shell);
      runOk(sb, buildFirewallScript(op({ op: "ufw_logging", level: "medium" }), { paths: sb.paths }).script, shell);
      runOk(sb, buildFirewallScript(op({ op: "ufw_reload" }), { paths: sb.paths }).script, shell);
      runOk(sb, buildFirewallScript(op({ op: "ufw_disable" }), { paths: sb.paths }).script, shell);
      assert.deepEqual(sb.calls(), [
        "ufw [default] [deny] [incoming]",
        "ufw [logging] [medium]",
        "ufw [reload]",
        "ufw [disable]",
      ]);
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: a failing ufw fails the run`, () => {
    const sb = sandbox();
    try {
      const r = sb.run(buildFirewallScript(op({ op: "ufw_reload" }), { paths: sb.paths }).script, shell, { ZS_FAIL_UFW: "1" });
      assert.equal(r.code, 1);
      assert.match(r.stderr, /The change failed/);
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: enable refuses without an SSH rule, accepts covering rules`, () => {
    const sb = sandbox();
    try {
      const enable = buildFirewallScript(op({ op: "ufw_enable", sshPort: 22 }), { paths: sb.paths }).script;
      let r = sb.run(enable, shell);
      assert.equal(r.code, 1, r.stderr);
      assert.match(r.stderr, /Refusing to enable/);
      assert.deepEqual(sb.calls(), [], "nothing ran");

      const rulesFile = join(sb.paths.ufwDir, "user.rules");
      const withTuple = (tuple) =>
        writeFileSync(rulesFile, `*filter\n### RULES ###\n\n### tuple ### ${tuple}\n-A ufw-user-input -j ACCEPT\n### END RULES ###\n`);

      // Rules that do not let SSH in.
      for (const tuple of [
        "deny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 out",
        "allow udp 22 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in",
        "route:allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
      ]) {
        withTuple(tuple);
        r = sb.run(enable, shell);
        assert.equal(r.code, 1, `${tuple} must not count: ${r.stderr}`);
      }
      // Rules that do.
      for (const tuple of [
        "allow tcp 22 0.0.0.0/0 any 203.0.113.0/24 in",
        "limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=7373682073657276",
        "allow any 22 0.0.0.0/0 any 0.0.0.0/0 in_eth0",
        "allow tcp 20:30 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 80,22,443 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in",
        "allow any any 0.0.0.0/0 any 198.51.100.7 in",
        "allow_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
      ]) {
        withTuple(tuple);
        sb.reset();
        r = sb.run(enable, shell);
        assert.equal(r.code, 0, `${tuple} must count: ${r.stderr}`);
        assert.deepEqual(sb.calls(), ["ufw [--force] [enable]"]);
      }

      // The SSH rule can be added in the same run, and the check sees it only
      // if ufw wrote it: with the stub it does not, so this also shows the
      // check runs after the add.
      writeFileSync(rulesFile, "");
      sb.reset();
      r = sb.run(buildFirewallScript(op({ op: "ufw_enable", sshPort: 2222, sshFrom: "203.0.113.0/24" }), { paths: sb.paths }).script, shell);
      assert.equal(r.code, 1);
      assert.deepEqual(sb.calls(), [
        "ufw [allow] [proto] [tcp] [from] [203.0.113.0/24] [to] [any] [port] [2222] [comment] [SSH, added by Zenstier before enabling]",
      ]);

      sb.reset();
      runOk(sb, buildFirewallScript(op({ op: "ufw_enable", force: true }), { paths: sb.paths }).script, shell);
      assert.deepEqual(sb.calls(), ["ufw [--force] [enable]"]);
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: rollback via the sleeper, then keep`, () => {
    const sb = sandbox();
    try {
      const id = "0123456789abcdef";
      const built = buildFirewallScript(
        op({ op: "ufw_default", direction: "incoming", policy: "deny", rollbackMinutes: 1 }),
        { paths: sb.paths, rollbackId: id },
      );
      assert.equal(built.rollbackId, id);
      // systemd-run fails, so the fallback sleeper is used.
      const r = sb.run(built.script, shell, { ZS_FAIL_SYSTEMD_RUN: "1" });
      assert.equal(r.code, 0, r.stderr);
      const dir = join(sb.paths.rollbackDir, id);
      assert.equal(readFileSync(join(dir, "via"), "utf8").trim(), "sleep");
      assert.ok(readFileSync(join(dir, "files/user.rules"), "utf8").includes("### RULES ###"));
      assert.ok(existsSync(join(dir, "files/default-ufw")));
      const due = Number(readFileSync(join(dir, "due"), "utf8"));
      assert.ok(Math.abs(due - (Date.now() / 1000 + 60)) < 10, `due ${due}`);
      assert.match(readFileSync(join(dir, "what"), "utf8"), /ufw default deny incoming, rollback in 1 min/);
      const pid = Number(readFileSync(join(dir, "pid"), "utf8"));
      // The sleeper must survive the command's process group being killed.
      assert.ok(isAlive(pid), "sleeper is running");

      const keep = buildFirewallScript(op({ op: "ufw_keep", rollbackId: id }), { paths: sb.paths }).script;
      const k = sb.run(keep, shell);
      assert.equal(k.code, 0, k.stderr);
      assert.ok(!existsSync(dir), "backup removed");
      waitFor(() => !isAlive(pid), "sleeper killed");
      assert.ok(sb.calls().some((c) => c === `systemctl [stop] [zenstier-fw-revert-${id}.timer]`));

      // Keeping twice reports that there is nothing to keep.
      const again = sb.run(keep, shell);
      assert.equal(again.code, 3);
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: rollback via systemd-run, and the revert restores files`, () => {
    const sb = sandbox();
    try {
      const id = "fedcba9876543210";
      const built = buildFirewallScript(op({ op: "ufw_enable", force: true, rollbackMinutes: 5 }), {
        paths: sb.paths,
        rollbackId: id,
      });
      // systemd-run "succeeds" only when /run/systemd/system exists; on a
      // host without it the sleeper is used. Either way the backup exists.
      const r = sb.run(built.script, shell);
      assert.equal(r.code, 0, r.stderr);
      const dir = join(sb.paths.rollbackDir, id);
      const via = readFileSync(join(dir, "via"), "utf8").trim();
      if (via === "systemd") {
        assert.ok(
          sb.calls().some((c) => c.startsWith(`systemd-run [--quiet] [--unit=zenstier-fw-revert-${id}] [--on-active=300]`)),
          sb.calls().join("\n"),
        );
      } else {
        process.kill(-Number(readFileSync(join(dir, "pid"), "utf8")), "SIGKILL");
      }

      // Simulate what the change did, then let the timer fire.
      writeFileSync(join(sb.paths.ufwDir, "ufw.conf"), "ENABLED=yes\nLOGLEVEL=low\n");
      writeFileSync(join(sb.paths.ufwDir, "user.rules"), "changed\n");
      sb.reset();
      const rev = spawnSync("/bin/sh", [join(dir, "revert.sh")], {
        env: { PATH: `${join(sb.root, "bin")}:/usr/bin:/bin`, ZS_LOG: join(sb.root, "calls.log") },
        encoding: "utf8",
      });
      assert.equal(rev.status, 0, rev.stderr);
      assert.equal(readFileSync(join(sb.paths.ufwDir, "ufw.conf"), "utf8"), "ENABLED=no\nLOGLEVEL=low\n");
      assert.ok(readFileSync(join(sb.paths.ufwDir, "user.rules"), "utf8").includes("### RULES ###"));
      assert.deepEqual(sb.calls().filter((c) => c.startsWith("ufw")), ["ufw [--force] [disable]"]);
      assert.ok(!existsSync(dir), "the revert removes its backup");
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: a failing change with rollback restores at once`, () => {
    const sb = sandbox();
    try {
      const id = "00000000000000aa";
      const built = buildFirewallScript(op({ op: "ufw_reload", rollbackMinutes: 2 }), { paths: sb.paths, rollbackId: id });
      const r = sb.run(built.script, shell, { ZS_FAIL_UFW: "1", ZS_FAIL_SYSTEMD_RUN: "1" });
      assert.equal(r.code, 1);
      assert.match(r.stderr, /restoring the previous rules now/);
      assert.ok(!existsSync(join(sb.paths.rollbackDir, id)), "the immediate revert cleaned up");
      // The sleeper finds nothing to do when it wakes; kill it rather than wait.
      spawnSync("/bin/sh", ["-c", `pkill -f ${join(sb.paths.rollbackDir, id)} || true`]);
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: fail2ban ban and unban`, () => {
    const sb = sandbox();
    try {
      runOk(sb, buildFirewallScript(op({ op: "f2b_ban", jail: "sshd", ip: "203.0.113.7" }), { paths: sb.paths }).script, shell);
      runOk(sb, buildFirewallScript(op({ op: "f2b_unban", jail: "nginx-http-auth", ip: "2001:db8::5" }), { paths: sb.paths }).script, shell);
      runOk(sb, buildFirewallScript(op({ op: "f2b_unban", ip: "203.0.113.7" }), { paths: sb.paths }).script, shell);
      assert.deepEqual(sb.calls(), [
        "fail2ban-client [set] [sshd] [banip] [203.0.113.7]",
        "fail2ban-client [set] [nginx-http-auth] [unbanip] [2001:db8::5]",
        "fail2ban-client [unban] [203.0.113.7]",
      ]);
    } finally {
      sb.cleanup();
    }
  });

  test(`${shell}: managed fail2ban file: write, hash check, restore on a bad config`, () => {
    const sb = sandbox();
    try {
      const file = join(sb.paths.fail2banJailD, "zenstier.local");
      const absent = managedFromReport(null);
      const add = buildFirewallScript(op({ op: "f2b_ignore_add", address: "203.0.113.0/24" }), {
        paths: sb.paths,
        managed: absent,
      });
      runOk(sb, add.script, shell);
      const written = readFileSync(file, "utf8");
      assert.match(written, /^# Managed by Zenstier/);
      assert.match(written, /\nignoreip = 127\.0\.0\.1\/8 ::1 203\.0\.113\.0\/24\n/);
      assert.deepEqual(sb.calls(), ["fail2ban-client [-t]", "fail2ban-client [ping]", "fail2ban-client [reload]"]);

      // Running the same script again: the file now exists, so the "absent"
      // expectation no longer holds and nothing is overwritten.
      let r = sb.run(add.script, shell);
      assert.equal(r.code, 3);
      assert.match(r.stderr, /changed since the last inventory/);

      const sha = execFileSync("sha256sum", [file], { encoding: "utf8" }).split(" ")[0];
      const current = { sha256: sha, config: { ignoreip: ["203.0.113.0/24"], jails: [] } };
      const jail = buildFirewallScript(
        op({ op: "f2b_jail", jail: "sshd", enabled: true, maxretry: 3, findtime: 600, bantime: 3600 }),
        { paths: sb.paths, managed: current },
      );
      // fail2ban-client -t rejects it: the previous file comes back.
      sb.reset();
      r = sb.run(jail.script, shell, { ZS_FAIL_FAIL2BAN_CLIENT: "1" });
      assert.equal(r.code, 1);
      assert.match(r.stderr, /previous file is restored/);
      assert.equal(readFileSync(file, "utf8"), written);
      assert.ok(!existsSync(`${file}.zenstier-new`) && !existsSync(`${file}.zenstier-prev`));

      runOk(sb, jail.script, shell);
      assert.match(readFileSync(file, "utf8"), /\[sshd\]\nenabled = true\nmaxretry = 3\nfindtime = 600\nbantime = 3600\n/);
    } finally {
      sb.cleanup();
    }
  });
}

function isAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function waitFor(cond, what) {
  const until = Date.now() + 5000;
  while (Date.now() < until) {
    if (cond()) return;
    spawnSync("sleep", ["0.1"]);
  }
  assert.fail(`timed out waiting: ${what}`);
}

// ── Managed config ───────────────────────────────────────────────────────────

test("managed config: untrusted reports are validated", () => {
  assert.throws(() => managedFromReport({ sha256: "x", ignoreip: [] }));
  assert.throws(() =>
    managedFromReport({ sha256: "a".repeat(64), ignoreip: ["1.2.3.4; touch pwned"], jails: [] }),
  );
  assert.throws(() =>
    managedFromReport({ sha256: "a".repeat(64), ignoreip: [], jails: [{ name: "sshd]\n[x", enabled: true }] }),
  );
  const ok = managedFromReport({
    sha256: "a".repeat(64),
    ignoreip: ["127.0.0.1/8", "::1", "203.0.113.7"],
    jails: [{ name: "sshd", enabled: true, maxretry: 4, findtime: 600, bantime: 3600 }],
  });
  assert.deepEqual(ok.config.ignoreip, ["203.0.113.7"]);
  assert.equal(ok.config.jails[0].maxretry, 4);
});

test("managed config: changes", () => {
  const base = { ignoreip: ["203.0.113.7"], jails: [] };
  assert.throws(() => applyManagedChange(base, { op: "f2b_ignore_add", address: "203.0.113.7" }));
  assert.throws(() => applyManagedChange(base, { op: "f2b_ignore_add", address: "::1" }));
  assert.throws(() => applyManagedChange(base, { op: "f2b_ignore_remove", address: "198.51.100.1" }));
  const removed = applyManagedChange(base, { op: "f2b_ignore_remove", address: "203.0.113.7" });
  assert.deepEqual(removed.ignoreip, []);
  const withJail = applyManagedChange(base, { op: "f2b_jail", jail: "sshd", enabled: true, maxretry: 5, findtime: 600, bantime: 600 });
  const updated = applyManagedChange(withJail, { op: "f2b_jail", jail: "sshd", enabled: false, maxretry: 3, findtime: 600, bantime: 600 });
  assert.equal(updated.jails.length, 1);
  assert.equal(updated.jails[0].enabled, false);
  const text = renderManagedFile(updated);
  assert.match(text, /\[DEFAULT\]\nignoreip = 127\.0\.0\.1\/8 ::1 203\.0\.113\.7\n\n\[sshd\]\nenabled = false\nmaxretry = 3/);
});

test("rollback needs an id; install needs a package manager", () => {
  assert.throws(() => buildFirewallScript(op({ op: "ufw_reload", rollbackMinutes: 5 })));
  assert.throws(() => buildFirewallScript(op({ op: "install", package: "ufw" })));
  const s = buildFirewallScript(op({ op: "install", package: "fail2ban" }), { packageManager: "dpkg" }).script;
  assert.match(s, /apt-get install -y -q -o DPkg::Lock::Timeout=300 fail2ban/);
});

test("ignoreip at its limit still fits in one command", () => {
  const many = Array.from({ length: 49 }, (_, i) => `2001:db8:${i.toString(16)}::/48`);
  const managed = { sha256: "a".repeat(64), config: { ignoreip: many, jails: [] } };
  const s = buildFirewallScript(op({ op: "f2b_ignore_add", address: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff" }), { managed });
  assert.ok(s.script.length <= 8192, `${s.script.length}`);
});

console.log(`${passed} passed, ${failures} failed`);
if (failures) process.exit(1);
