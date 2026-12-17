/**
 * Vulnerability scanning suite.
 *
 * Runs a local stub of the OSV API, points VULN_OSV_URL at it, and drives the
 * real scan service, ignores, the AI tool and the upgrade path against the
 * configured database and Redis. Devices are throwaways; nothing reaches the
 * broker (the upgrade is held by the approval policy or refused by the role
 * allowlist before anything is published). No request goes to the real OSV.
 *
 * Proves: findings per device with fixed versions and source-package mapping;
 * notices deduplicated against per-CVE records; lookups cached across devices
 * and teams; only ecosystem/name/version leave the server; team isolation;
 * resolution on upgrade; partial scans of a cut inventory resolve nothing they
 * cannot see; unsupported OS; no alerts on the first scan, then one per device
 * per scan at the rule's threshold, never for ignored advisories; ignore
 * expiry; permission checks; retries on 429; a failed scan keeps findings; the
 * upgrade goes through dispatchCommand (allowlist, approval policy).
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

// ── stub OSV ────────────────────────────────────────────────────────────────

type Vuln = { id: string; modified: string };
/** "ecosystem|name|version" → advisory ids. */
const index = new Map<string, string[]>();
const records = new Map<string, Record<string, unknown>>();
const bodies: string[] = [];
let queriesSeen = 0;
let detailFetches = 0;
let failAll = false;
let throttleNext = 0;

const MODIFIED = "2026-12-01T00:00:00Z";

function vuln(id: string, rec: Record<string, unknown>) {
  records.set(id, { id, modified: MODIFIED, published: "2026-11-01T00:00:00Z", ...rec });
}
function affected(ecosystem: string, name: string, fixed?: string) {
  return {
    package: { ecosystem, name },
    ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, ...(fixed ? [{ fixed }] : [])] }],
  };
}

const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  const chunks: Buffer[] = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks).toString("utf8");
    if (raw) bodies.push(raw);
    if (failAll) {
      res.writeHead(503, { "Retry-After": "0" }).end("down");
      return;
    }
    if (throttleNext > 0) {
      throttleNext--;
      res.writeHead(429, { "Retry-After": "0" }).end("slow down");
      return;
    }
    const json = (code: number, body: unknown) => {
      res.writeHead(code, { "Content-Type": "application/json" }).end(JSON.stringify(body));
    };
    if (req.method === "POST" && req.url === "/v1/querybatch") {
      const { queries } = JSON.parse(raw) as { queries: { package: { ecosystem: string; name: string }; version: string }[] };
      queriesSeen += queries.length;
      json(200, {
        results: queries.map((q) => {
          const ids = index.get(`${q.package.ecosystem}|${q.package.name}|${q.version}`) ?? [];
          return ids.length ? { vulns: ids.map((id): Vuln => ({ id, modified: MODIFIED })) } : {};
        }),
      });
      return;
    }
    const m = /^\/v1\/vulns\/(.+)$/.exec(req.url ?? "");
    if (req.method === "GET" && m) {
      detailFetches++;
      const rec = records.get(decodeURIComponent(m[1]!));
      if (rec) json(200, rec);
      else json(404, { code: 5, message: "Bug not found." });
      return;
    }
    json(404, { message: "not found" });
  });
});

// ── harness ─────────────────────────────────────────────────────────────────

let passed = 0;
let failed = 0;
function expect(name: string, condition: boolean, detail = "") {
  if (condition) {
    passed++;
    console.log(`  ✓ ${name}`);
  } else {
    failed++;
    console.log(`  ✗ ${name} — ${detail || "condition was false"}`);
  }
}
async function mustThrow(name: string, fn: () => Promise<unknown>, match?: RegExp) {
  try {
    await fn();
    expect(name, false, "was ALLOWED");
  } catch (err) {
    const msg = (err as Error).message;
    expect(`${name} — refused (${msg.slice(0, 90)})`, match ? match.test(msg) : true, msg);
  }
}

const U = "Ubuntu:22.04:LTS";

async function main() {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;

  await import("dotenv/config");
  process.env.VULN_OSV_URL = `http://127.0.0.1:${port}`;
  process.env.VULN_SCAN_ENABLED = "true";

  const { prisma } = await import("../src/server/infrastructure/db/prisma");
  const { hashPassword } = await import("../src/server/modules/auth/password");
  const { createTeam } = await import("../src/server/modules/teams/team.service");
  const scan = await import("../src/server/modules/vulnerabilities/scan.service");
  const vulns = await import("../src/server/modules/vulnerabilities/vuln.service");
  const { executeTool } = await import("../src/server/modules/ai/tools");
  type Permission = import("../src/server/modules/teams/permissions").Permission;

  // ── advisories ────────────────────────────────────────────────────────────
  vuln("UBUNTU-CVE-2099-0001", {
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }, { type: "Ubuntu", score: "high" }],
    details: "Buffer overflow in openssl.",
    affected: [affected(U, "openssl", "3.0.2-0ubuntu1.12")],
  });
  vuln("UBUNTU-CVE-2099-0002", { severity: [{ type: "Ubuntu", score: "low" }], affected: [affected(U, "openssl")] });
  vuln("USN-99000-1", { summary: "OpenSSL vulnerabilities", related: ["CVE-2099-0001"], affected: [affected(U, "openssl", "3.0.2-0ubuntu1.12")] });
  vuln("UBUNTU-CVE-2099-0100", {
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    affected: [affected(U, "curl", "7.81.0-1ubuntu1.15")],
  });
  vuln("UBUNTU-CVE-2099-0200", { severity: [{ type: "Ubuntu", score: "high" }], affected: [affected(U, "bash", "5.1-6ubuntu1.1")] });
  vuln("UBUNTU-CVE-2099-0201", { severity: [{ type: "Ubuntu", score: "critical" }], affected: [affected(U, "bash", "5.1-6ubuntu1.1")] });
  vuln("UBUNTU-CVE-2099-0300", { severity: [{ type: "Ubuntu", score: "medium" }], affected: [affected(U, "curl")] });
  vuln("ALSA-2099:0946", {
    summary: "Moderate: openssl security and bug fix update",
    upstream: ["CVE-2099-0286"],
    affected: [affected("AlmaLinux:9", "openssl-libs", "1:3.0.1-47.el9_1")],
  });
  index.set(`${U}|openssl|3.0.2-0ubuntu1.10`, ["UBUNTU-CVE-2099-0001", "UBUNTU-CVE-2099-0002", "USN-99000-1"]);
  index.set(`${U}|openssl|3.0.2-0ubuntu1.12`, ["UBUNTU-CVE-2099-0002"]);
  index.set(`${U}|curl|7.81.0-1ubuntu1.10`, ["UBUNTU-CVE-2099-0100"]);
  index.set(`AlmaLinux:9|openssl-libs|1:3.0.1-41.el9_0`, ["ALSA-2099:0946"]);

  // Every (ecosystem, name, version) the stub answers for, including the
  // ones added mid-run: cleared before (a crashed earlier run may have left
  // them) and after.
  const stubKeys = [...index.keys(), `${U}|bash|5.1-6ubuntu1`, `${U}|curl|7.81.0-1ubuntu1.15`];
  const clearStubCache = async () => {
    for (const key of stubKeys) {
      const [ecosystem, name, version] = key.split("|") as [string, string, string];
      await prisma.vulnPackageQuery.deleteMany({ where: { ecosystem, name, version } });
    }
  };
  await clearStubCache();
  await prisma.vulnAdvisory.deleteMany({ where: { id: { in: [...records.keys()] } } });

  // ── fixtures ──────────────────────────────────────────────────────────────
  const suffix = Date.now();
  const mkUser = async (tag: string) =>
    prisma.user.create({
      data: { email: `vuln-${tag}-${suffix}@test.local`, name: `Vuln ${tag}`, passwordHash: await hashPassword("not-a-real-password") },
    });
  const owner = await mkUser("owner");
  const viewer = await mkUser("viewer");
  const operator = await mkUser("operator");
  const ownerB = await mkUser("owner-b");
  const teamA = await createTeam(owner.id, `Vuln Test A ${suffix}`);
  const teamB = await createTeam(ownerB.id, `Vuln Test B ${suffix}`);
  const rolesA = await prisma.role.findMany({ where: { teamId: teamA.id } });
  const role = (name: string) => rolesA.find((r) => r.name === name)!;
  await prisma.teamMember.createMany({
    data: [
      { teamId: teamA.id, userId: viewer.id, roleId: role("Viewer").id },
      { teamId: teamA.id, userId: operator.id, roleId: role("Operator").id },
    ],
  });

  const ubuntuPkgs = (openssl: string, curl: string) => [
    { name: "bash", version: "5.1-6ubuntu1" },
    { name: "curl", version: curl },
    { name: "libcurl4", version: curl, source: "curl" },
    { name: "libssl3", version: openssl, source: "openssl" },
    { name: "openssl", version: openssl },
  ];
  const mkDevice = async (
    tag: string,
    os: [string, string],
    pm: string,
    packages: object[],
    opts: { teamId?: string; userId?: string; total?: number } = {},
  ) => {
    const d = await prisma.device.create({
      data: {
        userId: opts.userId ?? owner.id,
        teamId: opts.teamId ?? teamA.id,
        deviceId: `vuln-${tag}-${suffix}`,
        name: `${tag}-${suffix}`,
        hostname: `secret-host-${tag}-${suffix}`,
        status: "OFFLINE",
        osName: os[0],
        osVersion: os[1],
      },
    });
    await prisma.deviceFacts.create({
      data: {
        deviceId: d.id,
        packageManager: pm,
        packages,
        packagesTotal: opts.total ?? packages.length,
        truncated: (opts.total ?? packages.length) > packages.length,
        collectedAt: new Date(),
      },
    });
    return d;
  };
  const a1 = await mkDevice("a1", ["ubuntu", "22.04"], "dpkg", ubuntuPkgs("3.0.2-0ubuntu1.10", "7.81.0-1ubuntu1.10"));
  const a2 = await mkDevice("a2", ["ubuntu", "22.04"], "dpkg", ubuntuPkgs("3.0.2-0ubuntu1.10", "7.81.0-1ubuntu1.10"));
  const a3 = await mkDevice("a3", ["fedora", "39"], "rpm", [{ name: "bash", version: "5.2.15-5.fc39" }]);
  // Cut inventory: curl is beyond the cut, openssl is in the list.
  const a4 = await mkDevice("a4", ["ubuntu", "22.04"], "dpkg", ubuntuPkgs("3.0.2-0ubuntu1.12", "x").filter((p) => p.name.includes("ssl")), { total: 900 });
  const a5 = await mkDevice("a5", ["almalinux", "9.3"], "rpm", [
    { name: "openssl-libs", version: "3.0.1-41.el9_0", source: "openssl", source_version: "1:3.0.1-41.el9_0" },
  ]);
  const b1 = await mkDevice("b1", ["ubuntu", "22.04"], "dpkg", ubuntuPkgs("3.0.2-0ubuntu1.10", "7.81.0-1ubuntu1.10"), {
    teamId: teamB.id,
    userId: ownerB.id,
  });
  const allIds = [a1, a2, a3, a4, a5, b1].map((d) => d.id);

  // a4 already had an open curl finding from an earlier, complete inventory.
  await prisma.vulnAdvisory.upsert({
    where: { id: "UBUNTU-CVE-2099-0100" },
    create: { id: "UBUNTU-CVE-2099-0100", fetchedAt: new Date(0) },
    update: {},
  });
  await prisma.vulnFinding.create({
    data: { teamId: teamA.id, deviceId: a4.id, advisoryId: "UBUNTU-CVE-2099-0100", packageName: "curl", installedVersion: "7.81.0-1ubuntu1.10", fixedVersion: "7.81.0-1ubuntu1.15" },
  });
  await prisma.deviceVulnScan.create({
    data: { deviceId: a4.id, status: "OK", ecosystem: U, scannedAt: new Date(0), baselined: true },
  });

  const highRule = await prisma.alertRule.create({
    data: { teamId: teamA.id, userId: owner.id, name: `vuln high ${suffix}`, metric: "VULNERABILITY", threshold: 3, forMinutes: 0 },
  });
  const critRule = await prisma.alertRule.create({
    data: { teamId: teamA.id, userId: owner.id, name: `vuln critical ${suffix}`, metric: "VULNERABILITY", threshold: 4, forMinutes: 0 },
  });
  const alertsFired = (ruleId?: string) =>
    prisma.auditLog.count({
      where: {
        teamId: teamA.id,
        action: "ALERT_FIRED",
        metadata: { path: ["metric"], equals: "VULNERABILITY" },
        ...(ruleId ? { targetId: ruleId } : {}),
      },
    });
  const open = (deviceId: string) =>
    prisma.vulnFinding.findMany({ where: { deviceId, resolvedAt: null }, orderBy: { advisoryId: "asc" } });
  const scanOf = (deviceId: string) => prisma.deviceVulnScan.findUniqueOrThrow({ where: { deviceId } });
  // Other teams' leftover devices must not steal this run's ticks.
  const runOnly = async (ids: string[], now = new Date()) => {
    const out: string[] = [];
    for (const id of ids) out.push(await scan.scanDevice(id, now));
    return out;
  };

  try {
    // ── first scan ───────────────────────────────────────────────────────────
    console.log("\nFirst scan (baseline)");
    const first = await runOnly(allIds);
    expect("outcomes: ok, ok, unsupported, partial, ok, ok", first.join(",") === "ok,ok,unsupported,partial,ok,ok", first.join(","));
    const f1 = await open(a1.id);
    expect(
      "a1: per-CVE findings, USN notice deduplicated",
      f1.map((f) => f.advisoryId).join(",") === "UBUNTU-CVE-2099-0001,UBUNTU-CVE-2099-0002,UBUNTU-CVE-2099-0100",
      f1.map((f) => f.advisoryId).join(","),
    );
    const sslFinding = f1.find((f) => f.advisoryId === "UBUNTU-CVE-2099-0001");
    expect("openssl finding keyed on the source package with its binaries", sslFinding?.packageName === "openssl" && sslFinding.binaryPackages.join(",") === "libssl3,openssl", JSON.stringify(sslFinding));
    expect("fixed version picked from the advisory", sslFinding?.fixedVersion === "3.0.2-0ubuntu1.12", String(sslFinding?.fixedVersion));
    expect("no fixed version when none is released", f1.find((f) => f.advisoryId === "UBUNTU-CVE-2099-0002")?.fixedVersion === null);
    const adv = await prisma.vulnAdvisory.findUniqueOrThrow({ where: { id: "UBUNTU-CVE-2099-0001" } });
    expect("advisory cached with CVE alias, distro severity and CVSS score", adv.aliases.includes("CVE-2099-0001") && adv.severity === "HIGH" && adv.score === 9.8, JSON.stringify(adv));
    const curlAdv = await prisma.vulnAdvisory.findUniqueOrThrow({ where: { id: "UBUNTU-CVE-2099-0100" } });
    expect("severity from CVSS when the distro gives none (placeholder refreshed)", curlAdv.severity === "CRITICAL", curlAdv.severity);
    const a5f = await open(a5.id);
    expect("AlmaLinux: binary name with epoch, Red Hat severity, fixed version", a5f.length === 1 && a5f[0]!.fixedVersion === "1:3.0.1-47.el9_1", JSON.stringify(a5f));
    expect("AlmaLinux advisory MEDIUM from its summary prefix", (await prisma.vulnAdvisory.findUniqueOrThrow({ where: { id: "ALSA-2099:0946" } })).severity === "MEDIUM");

    const s3 = await scanOf(a3.id);
    expect("unsupported OS recorded, not an error", s3.status === "UNSUPPORTED" && /fedora/.test(s3.error ?? ""), `${s3.status} ${s3.error}`);
    expect("unsupported device has no findings", (await open(a3.id)).length === 0);

    const s4 = await scanOf(a4.id);
    expect("cut inventory scanned as PARTIAL", s4.status === "PARTIAL" && s4.packagesScanned === 2 && s4.packagesTotal === 900, `${s4.status} ${s4.packagesScanned}/${s4.packagesTotal}`);
    const f4 = await open(a4.id);
    expect(
      "partial scan keeps the finding of a package beyond the cut, adds what it saw",
      f4.map((f) => f.advisoryId).join(",") === "UBUNTU-CVE-2099-0002,UBUNTU-CVE-2099-0100",
      f4.map((f) => f.advisoryId).join(","),
    );

    expect("first scan of a device never alerts", (await alertsFired()) === 0, String(await alertsFired()));
    expect("scans are baselined", (await scanOf(a1.id)).baselined && (await scanOf(a2.id)).baselined);

    // ── caching and privacy ─────────────────────────────────────────────────
    console.log("\nCaching and what leaves the server");
    // Unique (ecosystem, name, version): bash, curl, openssl@10 (shared by a1,
    // a2, b1), openssl@12 (a4), openssl-libs (a5).
    expect("each distinct package queried once across devices and teams", queriesSeen === 5, `queries ${queriesSeen}`);
    expect("each advisory fetched once", detailFetches === records.size - 3, `fetches ${detailFetches}`);
    const leaked = bodies.filter((b) => /secret-host|vuln-a\d|vuln-b\d|Vuln Test|test\.local/.test(b));
    expect("requests carry no hostnames, device names, team names or emails", leaked.length === 0, leaked[0]?.slice(0, 120));
    const allowedKeys = bodies.every((b) => {
      const q = JSON.parse(b) as { queries?: Record<string, unknown>[] };
      return (q.queries ?? []).every((x) => Object.keys(x).sort().join(",") === "package,version");
    });
    expect("querybatch bodies hold only package{ecosystem,name} and version", allowedKeys);

    const before = queriesSeen;
    await prisma.deviceFacts.update({ where: { deviceId: a1.id }, data: { collectedAt: new Date() } });
    const unchanged = await runOnly([a1.id]);
    expect("unchanged inventory is not re-queried", unchanged[0] === "unchanged" && queriesSeen === before, `${unchanged[0]} ${queriesSeen - before}`);

    // ── team isolation ──────────────────────────────────────────────────────
    console.log("\nTeam isolation");
    const { rows: rowsA } = await vulns.loadTeamFindings(teamA.id);
    expect("team A sees only its devices' findings", rowsA.length > 0 && rowsA.every((r) => r.deviceRowId !== b1.id));
    const { rows: rowsB } = await vulns.loadTeamFindings(teamB.id);
    expect("team B sees its own findings only", rowsB.length === 3 && rowsB.every((r) => r.deviceRowId === b1.id), String(rowsB.length));
    await mustThrow("ignore on another team's device", () =>
      vulns.ignoreAdvisory(owner.id, teamA.id, { advisoryId: "UBUNTU-CVE-2099-0001", deviceId: b1.deviceId, reason: "not ours" }),
    /not found/i);
    await mustThrow("rescan another team's device", () => vulns.requestRescan(owner.id, teamA.id, b1.deviceId), /not found/i);
    expect("upgrade targets never include another team's device", (await vulns.upgradeTargets(teamA.id, { deviceIds: [b1.deviceId] })).length === 0);

    // ── permissions ─────────────────────────────────────────────────────────
    console.log("\nPermissions");
    await mustThrow("viewer cannot ignore", () =>
      vulns.ignoreAdvisory(viewer.id, teamA.id, { advisoryId: "UBUNTU-CVE-2099-0002", reason: "accepted" }),
    /permission/i);
    await mustThrow("operator (no vuln:manage) cannot ignore", () =>
      vulns.ignoreAdvisory(operator.id, teamA.id, { advisoryId: "UBUNTU-CVE-2099-0002", reason: "accepted" }),
    /permission/i);
    await mustThrow("operator cannot request a rescan", () => vulns.requestRescan(operator.id, teamA.id, a1.deviceId), /permission/i);
    const grants = await prisma.role.findMany({ where: { teamId: teamA.id, isSystem: true }, select: { name: true, permissions: true } });
    expect(
      "new teams: Owner and Admin hold vuln:manage, Operator and Viewer do not",
      grants.every((g) => g.permissions.includes("vuln:manage") === (g.name === "Owner" || g.name === "Admin")),
      grants.map((g) => `${g.name}:${g.permissions.includes("vuln:manage")}`).join(" "),
    );

    const actorOf = async (userId: string, teamId = teamA.id) => {
      const m = await prisma.teamMember.findFirstOrThrow({ where: { userId, teamId }, include: { role: true } });
      return { userId, teamId, permissions: new Set(m.role.permissions as Permission[]) };
    };
    const toolCtx = (actor: Awaited<ReturnType<typeof actorOf>>) => ({
      actor,
      sessionId: "verify",
      onProposal: () => {},
      onMemory: () => {},
      proposalsThisTurn: 0,
      runbookDraftsThisTurn: 0,
    });
    const call = (args: object) => ({ id: "c1", name: "list_vulnerabilities", arguments: JSON.stringify(args) });
    const ownerActor = await actorOf(owner.id);
    const r1 = await executeTool(toolCtx(ownerActor), call({ severity: "HIGH" }));
    expect("AI tool lists HIGH+ findings, wrapped as untrusted data", r1.ok && r1.content.includes("TOOL RESULT list_vulnerabilities") && r1.content.includes("UBUNTU-CVE-2099-0100") && !r1.content.includes("UBUNTU-CVE-2099-0002"), r1.content.slice(0, 300));
    expect("AI tool output stays inside the team", !r1.content.includes(b1.name));
    const r2 = await executeTool(toolCtx(ownerActor), call({ device: b1.name }));
    expect("AI tool cannot reach another team's device", !r2.ok && /No device/.test(r2.content), r2.content.slice(0, 200));
    const r3 = await executeTool(toolCtx(ownerActor), call({ device: a4.name }));
    expect("AI tool reports a partial scan", r3.ok && /PARTIAL/.test(r3.content), r3.content.slice(0, 200));
    const noRead = { userId: owner.id, teamId: teamA.id, permissions: new Set<Permission>(["ai:use"]) };
    const r4 = await executeTool(toolCtx(noRead), call({}));
    expect("AI tool needs device:read", !r4.ok && /Permission denied/.test(r4.content), r4.content.slice(0, 120));

    // ── ignores ─────────────────────────────────────────────────────────────
    console.log("\nIgnores and expiry");
    const now = new Date();
    await mustThrow("an expiry in the past is refused", () =>
      vulns.ignoreAdvisory(owner.id, teamA.id, { advisoryId: "UBUNTU-CVE-2099-0002", reason: "accepted", expiresAt: new Date(now.getTime() - 1000) }),
    /future/);
    await mustThrow("a reason is required", () => vulns.ignoreAdvisory(owner.id, teamA.id, { advisoryId: "UBUNTU-CVE-2099-0002", reason: " " }), /reason/i);
    const tomorrow = new Date(now.getTime() + 24 * 60 * 60_000);
    const ig = await vulns.ignoreAdvisory(owner.id, teamA.id, {
      advisoryId: "UBUNTU-CVE-2099-0002",
      deviceId: a1.deviceId,
      reason: "no exposure on this host",
      expiresAt: tomorrow,
    });
    const ignoredNow = (await vulns.loadTeamFindings(teamA.id, { deviceRowId: a1.id, now })).rows.find((r) => r.advisoryId === "UBUNTU-CVE-2099-0002");
    expect("device ignore applies to that device", ignoredNow?.ignored?.id === ig.id);
    const onA2 = (await vulns.loadTeamFindings(teamA.id, { deviceRowId: a2.id, now })).rows.find((r) => r.advisoryId === "UBUNTU-CVE-2099-0002");
    expect("…and not to other devices", onA2?.ignored === null);
    const later = new Date(now.getTime() + 2 * 24 * 60 * 60_000);
    const lapsed = (await vulns.loadTeamFindings(teamA.id, { deviceRowId: a1.id, now: later })).rows.find((r) => r.advisoryId === "UBUNTU-CVE-2099-0002");
    expect("the ignore lapses after its expiry", lapsed?.ignored === null);
    const audit = await prisma.auditLog.findFirst({ where: { teamId: teamA.id, action: "VULN_IGNORED", targetId: ig.id } });
    expect("ignoring is audited with the reason", (audit?.metadata as Record<string, unknown> | null)?.reason === "no exposure on this host");
    // Team-wide ignore of an advisory that is not on any device yet.
    await vulns.ignoreAdvisory(owner.id, teamA.id, { advisoryId: "UBUNTU-CVE-2099-0201", reason: "mitigated by AppArmor fleet-wide" });

    // ── upgrade resolves findings ─────────────────────────────────────────────
    console.log("\nResolution on upgrade");
    await prisma.deviceFacts.update({
      where: { deviceId: a1.id },
      data: { packages: ubuntuPkgs("3.0.2-0ubuntu1.12", "7.81.0-1ubuntu1.15"), collectedAt: new Date() },
    });
    throttleNext = 1; // the next OSV call is rate limited once
    const up = await runOnly([a1.id]);
    expect("rescan after an upgrade succeeds through a 429", up[0] === "ok", up[0]);
    const after = await prisma.vulnFinding.findMany({ where: { deviceId: a1.id }, orderBy: { advisoryId: "asc" } });
    const state = (id: string) => after.find((f) => f.advisoryId === id);
    expect("fixed advisories are resolved", state("UBUNTU-CVE-2099-0001")?.resolvedAt !== null && state("UBUNTU-CVE-2099-0100")?.resolvedAt !== null);
    expect("an unfixed advisory stays open with the new installed version", state("UBUNTU-CVE-2099-0002")?.resolvedAt === null && state("UBUNTU-CVE-2099-0002")?.installedVersion === "3.0.2-0ubuntu1.12");
    expect("upgrading raises no alert", (await alertsFired()) === 0);

    // ── new advisories for an unchanged inventory ────────────────────────────
    console.log("\nDaily refresh and alerts");
    index.set(`${U}|bash|5.1-6ubuntu1`, ["UBUNTU-CVE-2099-0200", "UBUNTU-CVE-2099-0201"]);
    index.set(`${U}|curl|7.81.0-1ubuntu1.15`, ["UBUNTU-CVE-2099-0300"]);
    const dayAgo = new Date(Date.now() - 25 * 60 * 60_000);
    await prisma.vulnPackageQuery.updateMany({ where: { ecosystem: U }, data: { fetchedAt: dayAgo } });
    await prisma.deviceVulnScan.update({ where: { deviceId: a1.id }, data: { scannedAt: dayAgo } });
    const refreshed = await runOnly([a1.id]);
    expect("daily refresh re-queries an unchanged inventory", refreshed[0] === "ok", refreshed[0]);
    const newOnA1 = (await open(a1.id)).map((f) => f.advisoryId);
    expect("newly published advisories become findings", ["UBUNTU-CVE-2099-0200", "UBUNTU-CVE-2099-0201", "UBUNTU-CVE-2099-0300"].every((id) => newOnA1.includes(id)), newOnA1.join(","));
    expect("the HIGH rule fired once for the device", (await alertsFired(highRule.id)) === 1, String(await alertsFired(highRule.id)));
    const fired = await prisma.auditLog.findFirst({ where: { teamId: teamA.id, action: "ALERT_FIRED", targetId: highRule.id } });
    const detail = String((fired?.metadata as Record<string, unknown> | null)?.detail ?? "");
    expect("one aggregated sentence naming the HIGH finding", /1 new vulnerability \(1 high\)/.test(detail) && detail.includes("CVE-2099-0200"), detail);
    expect("the medium finding is below the HIGH rule", !detail.includes("CVE-2099-0300"), detail);
    expect("the ignored critical advisory does not alert", !detail.includes("CVE-2099-0201") && (await alertsFired(critRule.id)) === 0, detail);

    // Same set again within the window: deduplicated.
    await prisma.deviceVulnScan.update({ where: { deviceId: a1.id }, data: { requestedAt: new Date() } });
    // Resolve and reopen the same set: identical alert content is deduplicated.
    await prisma.vulnFinding.updateMany({
      where: { deviceId: a1.id, advisoryId: { in: ["UBUNTU-CVE-2099-0200", "UBUNTU-CVE-2099-0201", "UBUNTU-CVE-2099-0300"] } },
      data: { resolvedAt: new Date() },
    });
    const qBefore = queriesSeen;
    await runOnly([a1.id]);
    expect("a requested rescan bypasses the lookup cache", queriesSeen > qBefore, `${queriesSeen - qBefore}`);
    expect("the same findings do not re-alert within the hour", (await alertsFired(highRule.id)) === 1);

    // ── failure keeps findings ─────────────────────────────────────────────────
    console.log("\nOSV unavailable");
    const openBefore = (await open(a2.id)).length;
    await prisma.deviceVulnScan.update({ where: { deviceId: a2.id }, data: { requestedAt: new Date() } });
    failAll = true;
    const down = await runOnly([a2.id]);
    failAll = false;
    const s2 = await scanOf(a2.id);
    expect("scan fails cleanly when OSV is down", down[0] === "failed" && s2.status === "FAILED" && /503|unreachable/.test(s2.error ?? ""), `${down[0]} ${s2.error}`);
    expect("findings are left as they were", (await open(a2.id)).length === openBefore);

    // ── upgrade path ───────────────────────────────────────────────────────────
    console.log("\nUpgrade affected packages");
    const targets = await vulns.upgradeTargets(teamA.id, { deviceIds: [a2.deviceId] });
    expect("upgrade targets are the binaries behind fixable findings", targets.length === 1 && targets[0]!.packages.join(",") === "curl,libcurl4,libssl3,openssl", JSON.stringify(targets));
    await prisma.device.update({ where: { id: a2.id }, data: { status: "ONLINE" } });
    await prisma.role.update({ where: { id: role("Operator").id }, data: { commandAllowlist: ["uptime"] } });
    await mustThrow("a role allowlist blocks the upgrade (dispatchCommand enforces it)", () =>
      vulns.upgradeVulnerablePackages(operator.id, teamA.id, { deviceIds: [a2.deviceId] }),
    );
    await prisma.team.update({ where: { id: teamA.id }, data: { approvalMode: "ALL" } });
    const commandsBefore = await prisma.command.count({ where: { teamId: teamA.id } });
    const held = await vulns.upgradeVulnerablePackages(owner.id, teamA.id, { deviceIds: [a2.deviceId] });
    const request = await prisma.commandApprovalRequest.findFirst({ where: { teamId: teamA.id }, orderBy: { createdAt: "desc" } });
    expect("the approval policy holds the upgrade", held.held.length === 1 && held.dispatched.length === 0, JSON.stringify(held));
    expect(
      "held request carries the fixed apt script with quoted package names",
      !!request && request.command.includes("apt-get install --only-upgrade") && request.command.includes("'libssl3' 'openssl'"),
      request?.command.slice(-120),
    );
    expect("nothing was dispatched", (await prisma.command.count({ where: { teamId: teamA.id } })) === commandsBefore);
    await mustThrow("an unsafe package name is refused, never escaped", async () => {
      const { packageUpgradeCommandFor } = await import("../src/server/modules/patches/patch-commands");
      const r = packageUpgradeCommandFor("dpkg", ["ok", "bad;rm -rf /"]);
      if (!r.ok) throw new Error(r.reason);
    }, /unexpected package name/);
  } finally {
    await prisma.vulnAdvisory.deleteMany({ where: { id: { in: [...records.keys()] } } });
    // Only the stub's rows: real cache rows stay.
    await clearStubCache();
    await prisma.team.deleteMany({ where: { id: { in: [teamA.id, teamB.id] } } });
    await prisma.user.deleteMany({ where: { id: { in: [owner.id, viewer.id, operator.id, ownerB.id] } } });
    await prisma.$disconnect();
    server.close();
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
