// Prometheus text exposition formatter.
//
// Run with: node --experimental-strip-types src/server/modules/metrics/exposition.test.mjs
import assert from "node:assert/strict";
import {
  escapeHelp,
  escapeLabelValue,
  formatValue,
  gauge,
  renderExposition,
} from "./exposition.ts";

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

test("label values escape backslash, quote and newline", () => {
  assert.equal(escapeLabelValue('a\\b"c\nd'), 'a\\\\b\\"c\\nd');
  // Order matters: the backslash added for a quote must not be doubled again.
  assert.equal(escapeLabelValue('"'), '\\"');
  assert.equal(escapeLabelValue("\\n"), "\\\\n");
  assert.equal(escapeLabelValue("plain 1.2.3-rc"), "plain 1.2.3-rc");
});

test("help escapes backslash and newline but leaves quotes", () => {
  assert.equal(escapeHelp('say "hi"\\\nbye'), 'say "hi"\\\\\\nbye');
});

test("special float values", () => {
  assert.equal(formatValue(NaN), "NaN");
  assert.equal(formatValue(Infinity), "+Inf");
  assert.equal(formatValue(-Infinity), "-Inf");
  assert.equal(formatValue(0), "0");
  assert.equal(formatValue(1.5), "1.5");
  assert.equal(formatValue(1733900000.123), "1733900000.123");
});

test("renders HELP, TYPE and samples, ending with a newline", () => {
  const out = renderExposition([
    {
      name: "zenstier_devices",
      help: "Devices by status.",
      type: "gauge",
      samples: [
        { labels: { status: "ONLINE" }, value: 3 },
        { labels: { status: "OFFLINE" }, value: 0 },
      ],
    },
    {
      name: "zenstier_events_total",
      help: "Events.",
      type: "counter",
      samples: [{ value: 42 }],
    },
  ]);
  assert.equal(
    out,
    [
      "# HELP zenstier_devices Devices by status.",
      "# TYPE zenstier_devices gauge",
      'zenstier_devices{status="ONLINE"} 3',
      'zenstier_devices{status="OFFLINE"} 0',
      "# HELP zenstier_events_total Events.",
      "# TYPE zenstier_events_total counter",
      "zenstier_events_total 42",
      "",
    ].join("\n"),
  );
});

test("multiple labels keep order and are escaped", () => {
  const out = renderExposition([
    gauge("zenstier_build_info", "Build.", 1, { version: 'v"1"', node_version: "v24\n" }),
  ]);
  assert.match(out, /^zenstier_build_info\{version="v\\"1\\"",node_version="v24\\n"\} 1$/m);
});

test("a family without samples still declares itself", () => {
  const out = renderExposition([
    { name: "zenstier_audit_sink_lag_events", help: "Lag.", type: "gauge", samples: [] },
  ]);
  assert.equal(
    out,
    "# HELP zenstier_audit_sink_lag_events Lag.\n# TYPE zenstier_audit_sink_lag_events gauge\n",
  );
});

test("empty label set renders no braces", () => {
  const out = renderExposition([gauge("zenstier_x", "X.", 1, {})]);
  assert.match(out, /^zenstier_x 1$/m);
});

test("nothing to render is an empty page", () => {
  assert.equal(renderExposition([]), "");
});

test("invalid names and duplicates are rejected", () => {
  assert.throws(() => renderExposition([gauge("zenstier-bad", "x", 1)]), /invalid metric name/);
  assert.throws(() => renderExposition([gauge("9lives", "x", 1)]), /invalid metric name/);
  assert.throws(
    () => renderExposition([gauge("zenstier_x", "x", 1, { "bad-label": "v" })]),
    /invalid label name/,
  );
  assert.throws(
    () => renderExposition([gauge("zenstier_x", "x", 1, { __name__: "v" })]),
    /invalid label name/,
  );
  assert.throws(
    () => renderExposition([gauge("zenstier_x", "x", 1), gauge("zenstier_x", "x", 2)]),
    /duplicate metric family/,
  );
});

console.log(`${passed} passed, ${failures} failed`);
if (failures) process.exit(1);
