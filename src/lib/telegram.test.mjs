// Telegram gateway helpers: HTML rendering and chunking, command and link
// code parsing, callback data signing and expiry.
//
// Run with: node --experimental-strip-types src/lib/telegram.test.mjs
import assert from "node:assert/strict";
import {
  CALLBACK_DATA_LIMIT,
  TELEGRAM_TEXT_LIMIT,
  chunkPlain,
  escapeHtml,
  formatLinkCode,
  generateLinkCode,
  newCallbackNonce,
  normalizeLinkCode,
  parseCommand,
  renderInline,
  renderTelegramHtml,
  signCallback,
  toolSummary,
  verifyCallback,
} from "./telegram.ts";

let failures = 0;
function test(name, fn) {
  try {
    fn();
    console.log(`  ✓ ${name}`);
  } catch (err) {
    failures++;
    console.log(`  ✗ ${name}\n    ${err.message}`);
  }
}

/**
 * A minimal model of Telegram's HTML parser: only b/code/pre tags, balanced,
 * not nested across each other, and no raw '<', '>' or bare '&' in text.
 * Returns the visible text, or throws like Telegram's "can't parse entities".
 */
function parseTelegramHtml(html) {
  const stack = [];
  let text = "";
  const re = /<(\/?)(b|code|pre)>|&(amp|lt|gt);|([<>&])|([^<>&]+)/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    if (m[2]) {
      if (m[1]) {
        if (stack.pop() !== m[2]) throw new Error(`unbalanced </${m[2]}>`);
      } else {
        if (m[2] === "pre" && stack.length) throw new Error("pre inside another entity");
        stack.push(m[2]);
      }
    } else if (m[3]) text += { amp: "&", lt: "<", gt: ">" }[m[3]];
    else if (m[4]) throw new Error(`raw ${m[4]} in text`);
    else text += m[5];
  }
  if (stack.length) throw new Error(`unclosed <${stack.at(-1)}>`);
  return text;
}

console.log("\nescaping");
test("escapes the three HTML specials and nothing else", () => {
  assert.equal(escapeHtml(`a<b>&c "d" 'e' _f_ *g*`), `a&lt;b&gt;&amp;c "d" 'e' _f_ *g*`);
});
test("inline code and bold become tags, their content escaped", () => {
  assert.equal(renderInline("run `rm -rf <dir> && ls` now **<b>**"), "run <code>rm -rf &lt;dir&gt; &amp;&amp; ls</code> now <b>&lt;b&gt;</b>");
});
test("headings become bold", () => {
  assert.equal(renderInline("## Disk & memory"), "<b>Disk &amp; memory</b>");
});
test("an unmatched backtick or star stays literal", () => {
  assert.equal(renderInline("a `b and **c"), "a `b and **c");
});
test("hostnames with underscores survive (the Markdown-mode failure)", () => {
  assert.equal(parseTelegramHtml(renderTelegramHtml("web_01 and db_02_primary")[0]), "web_01 and db_02_primary");
});
test("injected tags in model text are escaped, never interpreted", () => {
  const html = renderTelegramHtml('<a href="http://evil">click</a> <pre>x')[0];
  assert.ok(!html.includes("<a"));
  assert.equal(parseTelegramHtml(html), '<a href="http://evil">click</a> <pre>x');
});

console.log("\ncode blocks");
test("fences become <pre> with escaped content", () => {
  const [msg] = renderTelegramHtml("Try:\n```sh\ndf -h | sort > /tmp/x\n```\nDone.");
  assert.equal(msg, "Try:\n<pre>df -h | sort &gt; /tmp/x</pre>\nDone.");
});
test("an unclosed fence runs to the end and is still closed", () => {
  const [msg] = renderTelegramHtml("```\nls\nps");
  assert.equal(msg, "<pre>ls\nps</pre>");
});
test("an empty fence renders nothing", () => {
  assert.deepEqual(renderTelegramHtml("```\n```"), []);
});

console.log("\nchunking");
test("short text is one message", () => {
  assert.equal(renderTelegramHtml("hello\nworld").length, 1);
});
test("long prose splits under the limit, every chunk parses", () => {
  const para = Array.from({ length: 400 }, (_, i) => `Line ${i}: disk & <memory> on **web_${i}** with \`df -h\``).join("\n");
  const chunks = renderTelegramHtml(para);
  assert.ok(chunks.length > 1);
  for (const c of chunks) {
    assert.ok(c.length <= TELEGRAM_TEXT_LIMIT, `chunk of ${c.length}`);
    parseTelegramHtml(c);
  }
  const visible = chunks.map(parseTelegramHtml).join("\n");
  assert.ok(visible.includes("Line 0: disk & <memory> on web_0 with df -h"));
  assert.ok(visible.includes("Line 399:"));
});
test("a code block longer than a message continues in a new <pre>", () => {
  const code = Array.from({ length: 600 }, (_, i) => `echo "${i}" > /tmp/f${i} && cat /tmp/f${i}`).join("\n");
  const chunks = renderTelegramHtml(`before\n\`\`\`\n${code}\n\`\`\`\nafter`);
  assert.ok(chunks.length > 2);
  for (const c of chunks) {
    assert.ok(c.length <= TELEGRAM_TEXT_LIMIT);
    parseTelegramHtml(c);
  }
  const visible = chunks.map(parseTelegramHtml).join("\n");
  assert.ok(visible.startsWith("before\necho"));
  assert.ok(visible.endsWith("cat /tmp/f599\nafter"));
});
test("one enormous line of specials is hard-split without breaking an escape", () => {
  const line = "&<>".repeat(5000);
  const chunks = renderTelegramHtml(line);
  for (const c of chunks) {
    assert.ok(c.length <= TELEGRAM_TEXT_LIMIT);
    parseTelegramHtml(c);
  }
  assert.equal(chunks.map(parseTelegramHtml).join(""), line);
});
test("one enormous code line is hard-split inside <pre>", () => {
  const chunks = renderTelegramHtml("```\n" + "x<".repeat(4000) + "\n```");
  for (const c of chunks) {
    assert.ok(c.length <= TELEGRAM_TEXT_LIMIT);
    assert.ok(c.startsWith("<pre>") && c.endsWith("</pre>"));
    parseTelegramHtml(c);
  }
});
test("whitespace-only input yields no messages (Telegram refuses empty text)", () => {
  assert.deepEqual(renderTelegramHtml("  \n\n "), []);
});
test("plain chunking respects the limit and keeps the text", () => {
  const text = Array.from({ length: 1000 }, (_, i) => `row ${i}`).join("\n");
  const chunks = chunkPlain(text, 500);
  assert.ok(chunks.every((c) => c.length <= 500));
  assert.equal(chunks.join("\n"), text);
});
test("tool summary lists each tool once", () => {
  assert.equal(toolSummary(["get_metrics", "list_devices", "get_metrics"]), "Used: get_metrics, list_devices");
  assert.equal(toolSummary([]), "");
  assert.equal(toolSummary(["a", "b", "c"], 2), "Used: a, b, +1 more");
});

console.log("\ncommands");
test("parses a command with arguments", () => {
  assert.deepEqual(parseCommand("/link ABCD-EFGH", "ZenBot"), { name: "link", args: "ABCD-EFGH" });
});
test("accepts @botname, case-insensitively", () => {
  assert.deepEqual(parseCommand("/New@zenbot", "ZenBot"), { name: "new", args: "" });
});
test("ignores a command addressed to another bot", () => {
  assert.equal(parseCommand("/link@OtherBot ABC", "ZenBot"), null);
});
test("plain text is not a command", () => {
  assert.equal(parseCommand("how is web-01?", "ZenBot"), null);
  assert.equal(parseCommand("/ nope", "ZenBot"), null);
  assert.equal(parseCommand("a /link inside", "ZenBot"), null);
});
test("multi-line arguments are kept", () => {
  assert.deepEqual(parseCommand("/start\n  CODE1234 ", "ZenBot"), { name: "start", args: "CODE1234" });
});

console.log("\nlink codes");
test("generated codes normalise back to themselves", () => {
  for (let i = 0; i < 200; i++) {
    const code = generateLinkCode();
    assert.equal(code.length, 8);
    assert.equal(normalizeLinkCode(formatLinkCode(code)), code);
    assert.equal(normalizeLinkCode(formatLinkCode(code).toLowerCase()), code);
  }
});
test("ambiguous or foreign characters are not codes", () => {
  assert.equal(normalizeLinkCode("ABCD-EFG0"), null);
  assert.equal(normalizeLinkCode("ABCD-EFGI"), null);
  assert.equal(normalizeLinkCode("ABCDEFG"), null);
  assert.equal(normalizeLinkCode("ABCD EFGH J"), null);
  assert.equal(normalizeLinkCode("ABC<script>"), null);
});

console.log("\ncallback data");
const KEY = "unit-test-key-0123456789";
const NOW = 1_800_000_000;
const sign = (over = {}) =>
  signCallback({ nonce: newCallbackNonce(), action: "run", expiresAtSec: NOW + 600, subject: "teamA:5001", ...over }, KEY);
test("fits Telegram's 64-byte limit and carries no database id", () => {
  const data = sign({ action: "approve" });
  assert.ok(Buffer.byteLength(data) <= CALLBACK_DATA_LIMIT, `${data.length}`);
  assert.match(data, /^z1\.[A-Za-z0-9_-]{22}\.a\.[0-9a-z]+\.[A-Za-z0-9_-]{16}$/);
});
test("verifies for the user it was signed for", () => {
  const data = sign();
  const v = verifyCallback(data, "teamA:5001", KEY, NOW);
  assert.equal(v.ok, true);
  assert.equal(v.action, "run");
});
test("refuses another Telegram user pressing the same button", () => {
  assert.deepEqual(verifyCallback(sign(), "teamA:5002", KEY, NOW), { ok: false, reason: "bad_signature" });
});
test("refuses the same user pressing it on another team's bot", () => {
  assert.deepEqual(verifyCallback(sign(), "teamB:5001", KEY, NOW), { ok: false, reason: "bad_signature" });
});
test("refuses an edited action letter", () => {
  const data = sign({ action: "reject" }).replace(".x.", ".a.");
  assert.deepEqual(verifyCallback(data, "teamA:5001", KEY, NOW), { ok: false, reason: "bad_signature" });
});
test("refuses an extended expiry", () => {
  const parts = sign().split(".");
  parts[3] = (NOW + 999999).toString(36);
  assert.deepEqual(verifyCallback(parts.join("."), "teamA:5001", KEY, NOW), { ok: false, reason: "bad_signature" });
});
test("refuses a different key (another installation)", () => {
  assert.deepEqual(verifyCallback(sign(), "teamA:5001", "other-key-xxxxxxxxxxxx", NOW), { ok: false, reason: "bad_signature" });
});
test("refuses once expired", () => {
  const data = sign({ expiresAtSec: NOW + 10 });
  assert.equal(verifyCallback(data, "teamA:5001", KEY, NOW + 9).ok, true);
  assert.deepEqual(verifyCallback(data, "teamA:5001", KEY, NOW + 10), { ok: false, reason: "expired" });
});
test("refuses malformed data", () => {
  for (const d of ["", "z1", "z2.a.b.c.d", "z1.short.r.1.aaaaaaaaaaaaaaaa", `z1.${"a".repeat(22)}.q.1.${"a".repeat(16)}`, "x".repeat(65), 42]) {
    assert.equal(verifyCallback(d, "teamA:5001", KEY, NOW).reason, "malformed", String(d));
  }
});
test("nonces are unique", () => {
  const seen = new Set(Array.from({ length: 1000 }, newCallbackNonce));
  assert.equal(seen.size, 1000);
});

if (failures) {
  console.log(`\n✗ ${failures} failed`);
  process.exit(1);
}
console.log("\n✓ all passed");
