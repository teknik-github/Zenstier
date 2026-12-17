// Remote logs: the shared request schema and wire helpers in protocol.ts.
//
// Run with: node --experimental-strip-types src/lib/logs.test.mjs
//
// The agent applies the same rules again (agent/internal/logs), so these
// tests pin the server half: what can never be sent to a device.
import assert from "node:assert/strict";
import {
  LOGS_ID_PREFIX,
  LOG_LIMITS,
  logFrameSchema,
  logRequestSchema,
  logResultSchema,
  logTopics,
  logsTopic,
  relativeSeconds,
  resultPayloadSchema,
  commandPayloadSchema,
} from "./protocol.ts";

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

const ok = (req) => {
  const r = logRequestSchema.safeParse(req);
  assert.ok(r.success, `${JSON.stringify(req)} refused: ${r.error?.issues[0]?.message}`);
  return r.data;
};
const refused = (req) => {
  const r = logRequestSchema.safeParse(req);
  assert.ok(!r.success, `${JSON.stringify(req)} was accepted`);
};

check("journal queries with every filter are accepted", () => {
  ok({ source: "journal" });
  ok({
    source: "journal",
    units: ["ssh.service", "nginx@1.service", "user-1000.slice", "systemd-journald"],
    since: "90m",
    until: "2099-01-01T00:00:00Z",
    priority: 3,
    boot: "current",
    kernel: false,
    filter: "Failed password",
    regex: false,
    lines: LOG_LIMITS.maxLines,
  });
  ok({ source: "journal", since: "2026-12-01T08:00:00+07:00" });
  ok({ source: "journal", filter: "port \\d+$", regex: true, case_sensitive: true });
});

check("unit names cannot become options, globs or shell", () => {
  for (const u of ["-o", "--output=cat", "ssh*", "a b", "a;reboot", "$(id)", "a/b", "../x", "a\nb", "", "x".repeat(129)]) {
    refused({ source: "journal", units: [u] });
  }
  refused({ source: "journal", units: Array.from({ length: LOG_LIMITS.maxUnits + 1 }, (_, i) => `u${i}`) });
});

check("time values are relative ages or RFC 3339, bounded", () => {
  for (const since of ["yesterday", "-1h", "1w", "0m", "367d", "1 h", "--since", "2026-12-01 08:00:00", "1h; rm"]) {
    refused({ source: "journal", since });
  }
  refused({ source: "journal", since: "1h", until: "2h" }); // since after until
  assert.equal(relativeSeconds("15m"), 900);
  assert.equal(relativeSeconds("2d"), 172800);
  assert.equal(relativeSeconds("2026-01-01T00:00:00Z"), null);
});

check("priority, boot, lines and filter are bounded", () => {
  refused({ source: "journal", priority: 8 });
  refused({ source: "journal", priority: -1 });
  refused({ source: "journal", priority: 2.5 });
  refused({ source: "journal", boot: "-1" });
  refused({ source: "journal", lines: LOG_LIMITS.maxLines + 1 });
  refused({ source: "journal", lines: 0 });
  refused({ source: "journal", filter: "x".repeat(LOG_LIMITS.maxFilterLength + 1) });
  refused({ source: "journal", filter: "a\u0000b" });
  refused({ source: "journal", filter: "a\nb" });
});

check("files are confined to clean paths under /var/log", () => {
  ok({ source: "file", path: "/var/log/syslog" });
  ok({ source: "file", path: "/var/log/nginx/access.log", filter: "500", lines: 50 });
  for (const path of [
    "/etc/passwd",
    "/var/logs/x",
    "/var/log",
    "/var/log/",
    "/var/log/../../etc/shadow",
    "/var/log/./syslog",
    "/var/log//syslog",
    "var/log/syslog",
    "/var/log/sys\u0000log",
    `/var/log/${"a".repeat(LOG_LIMITS.maxPathLength)}`,
  ]) {
    refused({ source: "file", path });
  }
  refused({ source: "file" });
  // Journal-only fields make no sense for a file, and the reverse.
  refused({ source: "file", path: "/var/log/syslog", units: ["ssh"] });
  refused({ source: "file", path: "/var/log/syslog", since: "1h" });
  refused({ source: "journal", path: "/var/log/syslog" });
});

check("the file list takes nothing else", () => {
  ok({ source: "files" });
  refused({ source: "files", filter: "x" });
  refused({ source: "files", path: "/var/log/syslog" });
  refused({ source: "files", session_id: "abcdefgh-1234" });
  refused({ source: "shell" });
});

check("follow requests: no time range, small backlog, safe session id", () => {
  ok({ source: "journal", units: ["cron.service"], session_id: "0f8fad5b-d9cb-469f-a165-70867728950e", idle_sec: 90, max_sec: 1800, lines: 0 });
  refused({ source: "journal", session_id: "0f8fad5b-d9cb", since: "1h" });
  refused({ source: "journal", session_id: "0f8fad5b-d9cb", boot: "previous" });
  refused({ source: "journal", session_id: "0f8fad5b-d9cb", lines: LOG_LIMITS.maxFollowBacklog + 1 });
  for (const id of ["short", "has/slash-123", "has+plus-1234", "has#hash-1234", "x".repeat(65)]) {
    refused({ source: "journal", session_id: id });
  }
  refused({ source: "journal", session_id: "0f8fad5b-d9cb", max_sec: 3601 });
});

check("commands carry the request; ids and topics", () => {
  const cmd = commandPayloadSchema.parse({
    v: 1, id: `${LOGS_ID_PREFIX}abc`, type: "log_query", issued_at: "x", expires_at: "y",
    logs: { source: "journal", units: ["ssh.service"] },
  });
  assert.equal(cmd.type, "log_query");
  assert.deepEqual(cmd.logs, { source: "journal", units: ["ssh.service"] });
  assert.throws(() =>
    commandPayloadSchema.parse({ v: 1, id: "logs-x", type: "log_query", issued_at: "x", expires_at: "y", logs: { source: "journal", units: ["-o"] } }),
  );
  assert.equal(logTopics.in("dev1", "s1"), "zenstier/dev1/logs/s1/in");
  assert.deepEqual(logsTopic("zenstier/dev1/logs/s1/out"), { deviceId: "dev1", sessionId: "s1" });
  assert.equal(logsTopic("zenstier/dev1/logs/s1/in"), null);
  assert.equal(logsTopic("zenstier/dev1/pty/s1/out"), null);
  assert.equal(logsTopic("zenstier/dev1/logs/out"), null);
});

check("results: a malformed logs section is dropped, not the result", () => {
  const base = { v: 1, id: "logs-1", device_id: "d", kind: "result", status: "completed" };
  const good = resultPayloadSchema.parse({ ...base, logs: { source: "journal", entries: [{ t: "2026-12-17T10:00:00Z", p: 3, u: "a.service", m: "hi" }], scanned: 1 } });
  assert.equal(good.logs.entries[0].m, "hi");
  const bad = resultPayloadSchema.parse({ ...base, logs: { source: "journal", entries: [{ m: 5 }] } });
  assert.equal(bad.logs, undefined);
  assert.equal(bad.status, "completed");
  assert.equal(resultPayloadSchema.parse({ ...base, status: "failed", error_code: "logs_unavailable" }).error_code, "logs_unavailable");
  assert.ok(!logResultSchema.safeParse({ source: "journal", entries: Array.from({ length: LOG_LIMITS.maxLines + 1 }, () => ({ m: "x" })) }).success);
  assert.ok(!logResultSchema.safeParse({ source: "journal", entries: [{ m: "x".repeat(LOG_LIMITS.maxMessageBytes + 100) }] }).success);
});

check("follow frames", () => {
  assert.equal(logFrameSchema.parse({ t: "l", seq: 1, e: [{ m: "x" }], dropped: 2 }).dropped, 2);
  assert.equal(logFrameSchema.parse({ t: "x", reason: "idle timeout" }).t, "x");
  assert.ok(!logFrameSchema.safeParse({ t: "k" }).success); // keepalives only travel server → agent
  assert.ok(!logFrameSchema.safeParse({ t: "l", seq: 0, e: [] }).success);
});

if (failures) {
  console.log(`\n${failures} failed`);
  process.exit(1);
}
console.log("\nall passed");
