// Saved-script wrapper, quoting and parameter validation.
//
// Run with: node --experimental-strip-types src/lib/scripts.test.mjs
//
// The quoting tests execute the rendered wrapper with a real /bin/sh (and bash
// when installed), exactly as the agent does (`sh -c <command>`, stdin closed),
// so they check behaviour rather than the shape of the escaped string.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  diffLines,
  parseKeyValues,
  parseScriptHeader,
  renderScriptCommand,
  scriptParamsSchema,
  shellQuote,
  tokenizeArgs,
  validateParamValues,
} from "./scripts.ts";

let failures = 0;
let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
  } catch (err) {
    failures++;
    console.error(`FAIL ${name}\n  ${err.message}`);
  }
}

/** Runs a command the way the agent does: `sh -c`, no stdin, clean env. */
function agentExec(command, cwd) {
  return execFileSync("/bin/sh", ["-c", command], {
    cwd,
    env: { PATH: "/usr/local/bin:/usr/bin:/bin" },
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
  });
}

const NASTY = [
  "",
  "plain",
  "it's",
  "'",
  "''",
  "'\\''",
  '"double" quotes',
  "$HOME $(id) `id` ${PATH}",
  "back\\slash\\",
  "new\nline\n",
  "tab\tand  spaces  ",
  "; rm -rf / ; echo",
  "'; touch pwned; '",
  "\"; touch pwned; \"",
  "$(touch pwned)",
  "`touch pwned`",
  "* ? [a-z] ~",
  "-n",
  "--",
  "unicode: ünïcödé ✓ 日本",
  "!event !! history",
  "a\u0001b\u007fc",
];

const HAS_BASH = existsSync("/bin/bash") || existsSync("/usr/bin/bash");

test("shellQuote round-trips arbitrary values through sh", () => {
  for (const value of NASTY) {
    const out = agentExec(`printf '%s' ${shellQuote(value)}`);
    assert.equal(out, value, `value ${JSON.stringify(value)}`);
  }
});

const echoParams = scriptParamsSchema.parse([
  { name: "value", type: "string", maxLength: 4096 },
  { name: "Other_1", type: "string" },
]);

for (const interpreter of HAS_BASH ? ["sh", "bash"] : ["sh"]) {
  test(`${interpreter}: parameter values reach the script unchanged and never execute`, () => {
    const dir = mkdtempSync(join(tmpdir(), "zs-script-test-"));
    try {
      for (const value of NASTY) {
        const v = validateParamValues(echoParams, { value, Other_1: value });
        assert.ok(v.ok, `validation failed for ${JSON.stringify(value)}`);
        const command = renderScriptCommand({
          name: "echo-test",
          version: 2,
          interpreter,
          body: `printf '%s|%s' "$ZS_VALUE" "$ZS_OTHER_1"`,
          params: echoParams,
          values: v.values,
        });
        const out = agentExec(command, dir);
        assert.equal(out, `${value}|${value}`, `value ${JSON.stringify(value)}`);
      }
      assert.deepEqual(readdirSync(dir), [], "an injection attempt created a file");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test(`${interpreter}: the body runs verbatim, with $0 set to the script name`, () => {
    const body = [
      "#!/bin/sh",
      "set -eu",
      `greeting='it'"'"'s'`,
      'echo "$0: $greeting $(echo nested) `echo tick`"',
      "cat <<'EOF'",
      "heredoc $HOME stays literal",
      "EOF",
      "x=$(cat)  # stdin is closed, not the script text",
      'echo "stdin=[$x]"',
      "exit 3",
    ].join("\n");
    let status = 0;
    let out = "";
    try {
      out = agentExec(
        renderScriptCommand({ name: "body.test", version: 1, interpreter, body, params: [], values: {} }),
      );
    } catch (err) {
      status = err.status;
      out = err.stdout;
    }
    assert.equal(status, 3, "exit code must propagate");
    assert.equal(
      out,
      "body.test: it's nested tick\nheredoc $HOME stays literal\nstdin=[]\n",
    );
  });
}

test("rendered command has a readable header that parses back", () => {
  const command = renderScriptCommand({
    name: "restart-nginx",
    version: 12,
    interpreter: "bash",
    body: "systemctl restart nginx",
    params: [],
    values: {},
  });
  assert.ok(command.startsWith("# zenstier script: restart-nginx v12\n"));
  assert.deepEqual(parseScriptHeader(command), { name: "restart-nginx", version: 12 });
  assert.equal(parseScriptHeader("echo hi"), null);
  assert.equal(parseScriptHeader("# zenstier script: bad name v1\n"), null);
});

test("renderScriptCommand refuses unsafe names and NUL bytes", () => {
  const base = { version: 1, interpreter: "sh", body: "true", params: [], values: {} };
  assert.throws(() => renderScriptCommand({ ...base, name: "a b" }));
  assert.throws(() => renderScriptCommand({ ...base, name: "x'; rm" }));
  assert.throws(() => renderScriptCommand({ ...base, name: "ok", interpreter: "python" }));
  assert.throws(() => renderScriptCommand({ ...base, name: "ok", body: "a\0b" }));
  assert.throws(() =>
    renderScriptCommand({
      ...base,
      name: "ok",
      params: [{ name: "bad-name", type: "string", required: false }],
      values: { "bad-name": "x" },
    }),
  );
});

test("parameter names must be shell identifiers and unique case-insensitively", () => {
  for (const name of ["1abc", "a-b", "a b", "a$", "", "ä"]) {
    assert.equal(scriptParamsSchema.safeParse([{ name, type: "string" }]).success, false, name);
  }
  for (const name of ["a", "_x", "PORT_2", "snake_case"]) {
    assert.equal(scriptParamsSchema.safeParse([{ name, type: "string" }]).success, true, name);
  }
  assert.equal(
    scriptParamsSchema.safeParse([
      { name: "port", type: "string" },
      { name: "PORT", type: "number" },
    ]).success,
    false,
  );
});

test("definitions are checked: regex compiles, defaults are valid, enum options unique", () => {
  assert.equal(scriptParamsSchema.safeParse([{ name: "a", type: "string", pattern: "(" }]).success, false);
  assert.equal(
    scriptParamsSchema.safeParse([{ name: "a", type: "string", pattern: "[0-9]+", default: "abc" }]).success,
    false,
  );
  assert.equal(
    scriptParamsSchema.safeParse([{ name: "a", type: "enum", options: ["x", "y"], default: "z" }]).success,
    false,
  );
  assert.equal(scriptParamsSchema.safeParse([{ name: "a", type: "enum", options: ["x", "x"] }]).success, false);
  assert.equal(scriptParamsSchema.safeParse([{ name: "a", type: "enum", options: [] }]).success, false);
  // Empty strings from the editor mean "not set".
  const parsed = scriptParamsSchema.parse([{ name: "a", type: "string", pattern: "", default: "", description: " " }]);
  assert.equal(parsed[0].pattern, undefined);
  assert.equal(parsed[0].default, undefined);
  assert.equal(parsed[0].required, false);
});

const params = scriptParamsSchema.parse([
  { name: "host", type: "string", required: true, pattern: "[a-z0-9.-]+", maxLength: 20 },
  { name: "port", type: "number", default: 8080 },
  { name: "dry_run", type: "boolean", default: true },
  { name: "mode", type: "enum", options: ["fast", "safe"], required: true },
  { name: "note", type: "string" },
]);

test("values: defaults, coercion and stringification", () => {
  const r = validateParamValues(params, { host: "web-1", mode: "safe" });
  assert.ok(r.ok);
  assert.deepEqual(r.values, { host: "web-1", port: "8080", dry_run: "true", mode: "safe", note: "" });

  const r2 = validateParamValues(params, { host: "a", mode: "fast", port: "443", dry_run: "no", note: 5 });
  assert.ok(r2.ok);
  assert.deepEqual(r2.values, { host: "a", port: "443", dry_run: "false", mode: "fast", note: "5" });

  const r3 = validateParamValues(params, { host: "a", mode: "fast", port: 1.5, dry_run: false });
  assert.ok(r3.ok);
  assert.equal(r3.values.port, "1.5");
  assert.equal(r3.values.dry_run, "false");
});

test("values: rejections", () => {
  const bad = [
    [{ mode: "fast" }, /host is required/],
    [{ host: "", mode: "fast" }, /host is required/],
    [{ host: "UPPER", mode: "fast" }, /host must match/],
    [{ host: "a\nb", mode: "fast" }, /host must match/],
    [{ host: "ok; rm", mode: "fast" }, /host must match/],
    [{ host: "a".repeat(21), mode: "fast" }, /host must be at most 20/],
    [{ host: "a", mode: "turbo" }, /mode must be one of fast, safe/],
    [{ host: "a", mode: "fast", port: "0x10" }, /port must be a number/],
    [{ host: "a", mode: "fast", port: "1e3" }, /port must be a number/],
    [{ host: "a", mode: "fast", port: "Infinity" }, /port must be a number/],
    [{ host: "a", mode: "fast", dry_run: "maybe" }, /dry_run must be true or false/],
    [{ host: "a", mode: "fast", note: "a\0b" }, /note must not contain NUL/],
    [{ host: "a", mode: "fast", note: "x".repeat(1025) }, /note must be at most 1024/],
    [{ host: "a", mode: "fast", prot: "80" }, /Unknown parameter: prot/],
  ];
  for (const [input, message] of bad) {
    const r = validateParamValues(params, input);
    assert.equal(r.ok, false, JSON.stringify(input));
    assert.match(r.error, message, JSON.stringify(input));
  }
});

test("tokenizeArgs and parseKeyValues", () => {
  assert.deepEqual(tokenizeArgs(`a b=1  c="two words" d='it''s' e=x\\ y f=""`), {
    ok: true,
    words: ["a", "b=1", "c=two words", "d=its", "e=x y", "f="],
  });
  assert.deepEqual(tokenizeArgs(`msg="say \\"hi\\""`), { ok: true, words: ['msg=say "hi"'] });
  assert.equal(tokenizeArgs(`a="open`).ok, false);
  assert.deepEqual(parseKeyValues(["port=80", "msg=a=b", "empty="]), {
    ok: true,
    values: { port: "80", msg: "a=b", empty: "" },
  });
  assert.equal(parseKeyValues(["novalue"]).ok, false);
  assert.equal(parseKeyValues(["=x"]).ok, false);
  assert.equal(parseKeyValues(["a-b=1"]).ok, false);
  assert.equal(parseKeyValues(["a=1", "a=2"]).ok, false);
});

test("diffLines", () => {
  assert.deepEqual(diffLines("a\nb\nc", "a\nx\nc\nd"), [
    { kind: "same", text: "a" },
    { kind: "del", text: "b" },
    { kind: "add", text: "x" },
    { kind: "same", text: "c" },
    { kind: "add", text: "d" },
  ]);
  assert.deepEqual(diffLines("same", "same"), [{ kind: "same", text: "same" }]);
});

console.log(`${passed} passed, ${failures} failed${HAS_BASH ? "" : " (bash not installed: sh only)"}`);
if (failures > 0) process.exit(1);
