/**
 * Live test of agent tamper detection and TLS pin delivery
 * (pnpm integrity:verify).
 *
 * Part 1, no database: pin parsing and set ids, the pin of the dev broker
 * certificate against scripts/tls-pin.sh, the agent-holds-set rule the worker
 * uses to decide on a push, and the wire schema (a malformed integrity report
 * must not cost the status it rides on).
 *
 * Part 2, the real integrity service against Postgres, on a throwaway team:
 *
 *   first report                  → baseline, OK
 *   unit file edited              → SUSPECTED, DEVICE_TAMPER_SUSPECTED audited
 *   accepted                      → OK, DEVICE_TAMPER_ACKNOWLEDGED audited
 *   update_agent sent, new binary → OK, baseline moves
 *   rollback reported, old binary → OK
 *   binary swapped by hand        → SUSPECTED
 *   binary ≠ signed release       → SUSPECTED from the first report
 *   another team acknowledges     → refused
 *   agent_integrity compliance    → FAIL while suspected, PASS once accepted
 *
 * Part 2 is skipped until the agent_integrity migration is applied. Nothing
 * here publishes to the broker or evaluates alert rules, so other teams are
 * never notified.
 */
import "dotenv/config";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { redis } from "../src/server/infrastructure/events/bus";
import {
  factsSchema,
  integritySchema,
  PROTOCOL_VERSION,
  statusPayloadSchema,
} from "../src/lib/protocol";
import { PERMISSIONS, SYSTEM_ROLES } from "../src/server/modules/teams/permissions";

let passed = 0;
let failed = 0;
function check(name: string, ok: boolean, detail = "") {
  if (ok) {
    passed++;
    console.log(`  ✓ ${name}`);
  } else {
    failed++;
    console.log(`  ✗ ${name} ${detail}`);
  }
}

const hex = (c: string) => c.repeat(64);
const pin = (seed: string) => Buffer.alloc(32, seed).toString("base64");

async function pinsAndSchema() {
  console.log("\nPart 1: pins and wire schema");
  const pins = await import("../src/server/modules/devices/tls-pins");

  const p = pin("a");
  check("pin parses bare", pins.parsePin(p) === p);
  check("pin parses with sha256// prefix", pins.parsePin(`sha256//${p}`) === p);
  check("short pin refused", pins.parsePin("abc") === null);
  check("hex is not a pin", pins.parsePin(hex("a")) === null);
  let threw = false;
  try {
    pins.parsePinList(`${p},nope`, "X");
  } catch {
    threw = true;
  }
  check("an invalid pin in a list is an error, not silently dropped", threw);
  check("list is de-duplicated and sorted", JSON.stringify(pins.parsePinList(`${pin("b")}, ${p}, ${p}`, "X")) === JSON.stringify([p, pin("b")].sort()));
  check("set id is deterministic", pins.pinSetId([p], []) === pins.pinSetId([p], []));
  check("set id depends on the endpoint", pins.pinSetId([p], []) !== pins.pinSetId([], [p]));

  const cert = "infra/mosquitto/certs/server.crt";
  if (existsSync(cert)) {
    const fromNode = pins.pinFromPemFile(cert);
    const fromShell = execFileSync("sh", ["scripts/tls-pin.sh", cert]).toString().trim();
    check("server pin of the broker certificate matches scripts/tls-pin.sh", fromNode === fromShell, `${fromNode} vs ${fromShell}`);
  } else {
    console.log("  - skipped broker certificate pin: run ./scripts/bootstrap.sh first");
  }

  const desired = { id: "pins-x", broker: [p], server: [] };
  const ep = (id: string, pending: string[] = []) => ({
    id,
    pins: [],
    pending: pending.map((i) => ({ id: i, pins: [] })),
  });
  check("held when enforced", pins.holdsPinSet({ broker: ep("pins-x"), server: ep("pins-x") }, desired));
  check("held when pending", pins.holdsPinSet({ broker: ep("pins-old", ["pins-x"]), server: ep("pins-x") }, desired));
  check("not held when one endpoint lacks it", !pins.holdsPinSet({ broker: ep("pins-x"), server: ep("pins-old") }, desired));
  check("not held without a report", !pins.holdsPinSet(undefined, desired));

  const status = (integrity: unknown) =>
    statusPayloadSchema.parse({ v: PROTOCOL_VERSION, state: "online", device_id: "dev-x", integrity });
  const good = status({ binary_sha256: hex("a"), units: [], config_mode: "0600", tls_pins: { broker: { id: "pins-x", pins: [p] }, server: { pins: [] } } });
  check("status carries integrity", good.integrity?.binary_sha256 === hex("a") && good.integrity?.tls_pins?.broker.id === "pins-x");
  const bad = status({ binary_sha256: "not-a-hash" });
  check("malformed integrity is dropped, status kept", bad.integrity === undefined && bad.state === "online");
  const facts = factsSchema.parse({ packages_total: 0, integrity: { config_sha256: hex("c") } });
  check("facts carry integrity", facts.integrity?.config_sha256 === hex("c"));

  check("device:manage_integrity is a permission", (PERMISSIONS as readonly string[]).includes("device:manage_integrity"));
  const role = (name: string) => SYSTEM_ROLES.find((r) => r.name === name)!.permissions as string[];
  check("Owner and Admin hold it; Operator and Viewer do not",
    role("Owner").includes("device:manage_integrity") &&
      role("Admin").includes("device:manage_integrity") &&
      !role("Operator").includes("device:manage_integrity") &&
      !role("Viewer").includes("device:manage_integrity"));
}

async function migrationApplied(): Promise<boolean> {
  const rows = await prisma.$queryRaw<{ exists: boolean }[]>`
    SELECT EXISTS (
      SELECT 1 FROM information_schema.tables WHERE table_name = 'device_integrity'
    ) AS exists`;
  return rows[0]?.exists === true;
}

async function serviceFlow() {
  console.log("\nPart 2: baseline, tamper and acknowledgement through the service");
  if (!(await migrationApplied())) {
    console.log("  - skipped: apply the agent_integrity migration first (pnpm db:migrate)");
    return;
  }
  const { createTeam } = await import("../src/server/modules/teams/team.service");
  const svc = await import("../src/server/modules/devices/integrity.service");
  const { evaluateDevice } = await import("../src/server/modules/compliance/compliance.service");

  const suffix = `${Date.now()}-${randomBytes(3).toString("hex")}`;
  // Unique, so no real release on disk or in agent_release_hashes applies.
  const arch = `verify${randomBytes(3).toString("hex")}`;
  const version = `9.${Date.now() % 1000}.0`;
  const owner = await prisma.user.create({
    data: { email: `intverify-${suffix}@test.local`, name: "Integrity verify" },
  });
  const team = await createTeam(owner.id, `Integrity Verify ${suffix}`);
  const other = await createTeam(owner.id, `Integrity Verify Other ${suffix}`);
  const actor = { userId: owner.id, teamId: team.id };

  try {
    const row = await prisma.device.create({
      data: { userId: owner.id, teamId: team.id, deviceId: `dev-intv${randomBytes(5).toString("hex")}`, name: "intverify", arch, agentVersion: version },
    });
    const device = { id: row.id, deviceId: row.deviceId, teamId: team.id, name: row.name, arch, agentVersion: version };
    const rule = await prisma.complianceRule.create({
      data: { teamId: team.id, createdById: owner.id, name: "Agent integrity", type: "agent_integrity", config: {}, severity: "CRITICAL" },
    });

    const unit = "/etc/systemd/system/zenstier.service";
    const report = (o: Record<string, unknown> = {}) =>
      integritySchema.parse({
        version,
        arch,
        binary_sha256: hex("a"),
        units: [{ path: unit, sha256: hex("d") }],
        config_sha256: hex("c"),
        config_mode: "0600",
        config_uid: 0,
        config_gid: 0,
        ...o,
      });
    const state = async () => prisma.deviceIntegrity.findUniqueOrThrow({ where: { deviceId: row.id } });
    const audits = (action: string) =>
      prisma.auditLog.count({ where: { teamId: team.id, targetId: row.id, action: action as never } });
    const compliance = async () => {
      await evaluateDevice(row.id);
      return (await prisma.complianceResult.findFirst({ where: { ruleId: rule.id, deviceId: row.id } }))?.status;
    };

    check("compliance is UNKNOWN before any report", (await compliance()) === "UNKNOWN");

    await svc.recordIntegrity(device, report());
    let s = await state();
    check("first report baselines the device", s.state === "OK" && s.binaryVerdict === "unsigned");
    check("compliance passes on a fresh baseline", (await compliance()) === "PASS");

    await svc.recordIntegrity(device, report());
    check("an identical report stays OK", (await state()).state === "OK");

    await svc.recordIntegrity(device, report({ units: [{ path: unit, sha256: hex("e") }] }));
    s = await state();
    check("edited unit file → SUSPECTED", s.state === "SUSPECTED" && s.reasons.some((r) => r.includes(unit)), JSON.stringify(s.reasons));
    check("DEVICE_TAMPER_SUSPECTED audited once", (await audits("DEVICE_TAMPER_SUSPECTED")) === 1);
    check("compliance fails while suspected", (await compliance()) === "FAIL");
    const byDevice = await svc.integrityByDevice([row.id]);
    check("alert evaluator sees the suspicion", byDevice.get(row.id)?.state === "SUSPECTED");

    await svc.recordIntegrity(device, report({ units: [{ path: unit, sha256: hex("e") }] }));
    check("a repeated report does not audit again", (await audits("DEVICE_TAMPER_SUSPECTED")) === 1);

    let refused = false;
    try {
      await svc.acknowledgeIntegrity({ userId: owner.id, teamId: other.id }, row.deviceId);
    } catch {
      refused = true;
    }
    check("another team cannot acknowledge", refused && (await state()).state === "SUSPECTED");

    await svc.acknowledgeIntegrity(actor, row.deviceId);
    s = await state();
    check("acknowledged → OK, edited unit is the new baseline", s.state === "OK" && s.reasons.length === 0 && s.acknowledgedBy === owner.id);
    check("DEVICE_TAMPER_ACKNOWLEDGED audited", (await audits("DEVICE_TAMPER_ACKNOWLEDGED")) === 1);
    check("compliance passes again", (await compliance()) === "PASS");
    const accepted = { units: [{ path: unit, sha256: hex("e") }] };

    // Official update: the hash Zenstier sent arrives.
    const next = `9.${(Date.now() % 1000) + 1}.0`;
    await svc.expectAgentUpdate(row.id, { version: next, arch, sha256: hex("b") });
    await svc.recordIntegrity(device, report({ ...accepted, version: next, binary_sha256: hex("b") }));
    s = await state();
    check("update_agent's binary accepted", s.state === "OK" && s.binaryVerdict === "release", `${s.state} ${s.binaryVerdict} ${JSON.stringify(s.reasons)}`);

    // The guard rolls back to the previous binary and reports it.
    await prisma.agentUpdateRollback.create({
      data: { deviceId: row.id, fromVersion: version, toVersion: next, code: "crash_loop", reason: "verify", rolledBackAt: new Date() },
    });
    await svc.recordIntegrity(device, report(accepted));
    s = await state();
    check("automatic rollback to the previous binary accepted", s.state === "OK", JSON.stringify(s.reasons));

    await svc.recordIntegrity(device, report({ ...accepted, binary_sha256: hex("f") }));
    s = await state();
    check("binary swapped by hand → SUSPECTED", s.state === "SUSPECTED" && s.reasons.some((r) => r.includes("outside an agent update")));
    await svc.acknowledgeIntegrity(actor, row.deviceId);

    // A signed release exists for this version, and the binary is not it.
    await svc.rememberRelease({ version, arch, sha256: hex("9") });
    await svc.recordIntegrity(device, report({ ...accepted, binary_sha256: hex("f") }));
    s = await state();
    check("binary differing from the signed release → SUSPECTED", s.state === "SUSPECTED" && s.binaryVerdict === "mismatch", `${s.state} ${s.binaryVerdict}`);
  } finally {
    await prisma.agentReleaseHash.deleteMany({ where: { arch } }).catch(() => undefined);
    await prisma.team.delete({ where: { id: team.id } }).catch(() => undefined);
    await prisma.team.delete({ where: { id: other.id } }).catch(() => undefined);
    await prisma.user.delete({ where: { id: owner.id } }).catch(() => undefined);
  }
}

async function main() {
  await pinsAndSchema();
  await serviceFlow();
  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await prisma.$disconnect();
  redis().disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error("suite error:", e);
  process.exit(1);
});
