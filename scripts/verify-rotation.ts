/**
 * Live test of broker credential rotation (pnpm rotation:verify).
 *
 * Part 1, broker only: throwaway Dynamic Security clients prove that
 * setClientPassword drops the live session, that the old password works until
 * the switch and not after, that the new one works after it, and that other
 * devices are untouched.
 *
 * Part 2, the real rotation code against the broker, Postgres and Redis:
 * a throwaway team enrolls four devices through the normal enrollment path,
 * each driven by a simulated agent that follows the Go agent's rules
 * (internal/creds): stage, acknowledge, fall back through candidates on a
 * refused password, report the active credential id on connect.
 *
 *   A  supports rotation             → rotates, old password refused after
 *   B  bystander, never rotated      → never disconnected, password intact
 *   C  predates rotation (rejects)   → FAILED, broker unchanged
 *   D  never answers                 → FAILED on timeout, broker unchanged
 *
 * Part 2 is skipped until the credential_rotation migration is applied.
 * Results are checked by outcome, so a running worker that picks a rotation
 * up first does not change the verdict.
 */
import "dotenv/config";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { randomBytes, randomUUID } from "node:crypto";
import bcrypt from "bcryptjs";
import mqtt, { type MqttClient } from "mqtt";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { redis } from "../src/server/infrastructure/events/bus";
import { dynsec, assertDynsecOk } from "../src/server/infrastructure/mqtt/dynsec";
import { DEVICE_ROLE } from "../src/server/infrastructure/mqtt/roles";
import { PROTOCOL_VERSION, commandPayloadSchema, topics } from "../src/lib/protocol";

const url = process.env.MQTT_URL!;
const ca = process.env.MQTT_CA_FILE
  ? [readFileSync(resolve(process.cwd(), process.env.MQTT_CA_FILE))]
  : undefined;
const tls = ca ? { ca, rejectUnauthorized: true } : {};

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

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const newPassword = () => randomBytes(32).toString("base64url");

async function waitFor(what: () => boolean | Promise<boolean>, ms: number, step = 200) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if (await what()) return true;
    await sleep(step);
  }
  return what();
}

function isAuthRefusal(err: unknown): boolean {
  const code = (err as { code?: number }).code;
  return code === 4 || code === 5;
}

/** Connects once; null when the broker refuses the password. */
async function tryConnect(username: string, password: string, clientId: string) {
  try {
    return await mqtt.connectAsync(url, {
      clientId,
      username,
      password,
      protocolVersion: 4,
      clean: true,
      reconnectPeriod: 0,
      connectTimeout: 5_000,
      ...tls,
    });
  } catch (err) {
    if (isAuthRefusal(err)) return null;
    throw err;
  }
}

/** A wrong password is refused before the broker looks at sessions, so this
 * never disturbs a live client. A right one takes over a pinned client id. */
async function accepts(username: string, password: string, clientId: string) {
  const c = await tryConnect(username, password, clientId);
  if (!c) return false;
  await c.endAsync(true);
  return true;
}

// ── Part 1 ──────────────────────────────────────────────────────────────────

async function brokerOnly() {
  console.log("\nPart 1: broker semantics (throwaway dynsec clients)");
  const tag = randomBytes(4).toString("hex");
  const A = `rotverify-a-${tag}`;
  const B = `rotverify-b-${tag}`;
  const oldA = newPassword();
  const newA = newPassword();
  const passB = newPassword();

  // No client id pin, unlike real devices, so probes can use their own ids
  // without taking over the session under test.
  for (const [u, p] of [[A, oldA], [B, passB]] as const) {
    assertDynsecOk(
      await dynsec.send([
        { command: "createClient", username: u, password: p, roles: [{ rolename: DEVICE_ROLE, priority: 0 }] },
      ]),
    );
  }

  try {
    const a = await tryConnect(A, oldA, `${A}-live`);
    const b = await tryConnect(B, passB, `${B}-live`);
    check("both devices connect with their enrollment passwords", !!a && !!b);
    let bClosed = false;
    b?.on("close", () => (bClosed = true));
    const aClosed = new Promise<boolean>((res) => {
      const t = setTimeout(() => res(false), 4_000);
      a?.once("close", () => {
        clearTimeout(t);
        res(true);
      });
    });

    check("before the switch: the new password is refused", !(await accepts(A, newA, `${A}-probe1`)));
    check("before the switch: the old password still works", await accepts(A, oldA, `${A}-probe2`));

    assertDynsecOk(await dynsec.send([{ command: "setClientPassword", username: A, password: newA }]));
    check("setClientPassword drops the live session", await aClosed);
    check("after the switch: the old password is refused", !(await accepts(A, oldA, `${A}-probe3`)));
    check("after the switch: the new password works", await accepts(A, newA, `${A}-probe4`));

    assertDynsecOk(await dynsec.send([{ command: "setClientPassword", username: A, password: newA }]));
    check("setting the same password again is harmless", await accepts(A, newA, `${A}-probe5`));

    check("other device never disconnected", !bClosed && !!b?.connected);
    check("other device's password still works", await accepts(B, passB, `${B}-probe`));
    a?.end(true);
    await b?.endAsync(true);
  } finally {
    await dynsec.send([
      { command: "deleteClient", username: A },
      { command: "deleteClient", username: B },
    ]);
  }
}

// ── Part 2 ──────────────────────────────────────────────────────────────────

type Behaviour = "ack" | "reject" | "silent";

/**
 * Mirrors agent/internal/creds and the dispatcher's rotate_credential
 * handling, closely enough to exercise the server against the real broker.
 */
class SimAgent {
  current: string;
  credentialId = "";
  pending: { id: string; password: string }[] = [];
  cursor = 0;
  client: MqttClient | null = null;
  closes = 0;
  refused = 0;
  stopped = false;
  /** Passwords seen in rotate_credential, for leak and refusal checks. */
  received: { id: string; password: string; newRefusedBeforeAck?: boolean }[] = [];
  readonly session = randomUUID();

  constructor(
    readonly deviceId: string,
    password: string,
    readonly behaviour: Behaviour,
  ) {
    this.current = password;
  }

  private candidates() {
    return [this.current, ...this.pending.map((p) => p.password)];
  }

  async run() {
    while (!this.stopped) {
      const list = this.candidates();
      if (this.cursor >= list.length) this.cursor = 0;
      const given = list[this.cursor]!;
      let c: MqttClient | null;
      try {
        c = await tryConnect(this.deviceId, given, this.deviceId);
      } catch {
        await sleep(300);
        continue;
      }
      if (!c) {
        this.refused++;
        this.cursor = (this.cursor + 1) % list.length;
        await sleep(200);
        continue;
      }
      // Connected: promote a pending password that worked.
      const i = this.candidates().indexOf(given);
      if (i > 0) {
        const winner = this.pending[i - 1]!;
        this.current = winner.password;
        this.credentialId = winner.id;
        this.pending = this.pending.slice(0, i - 1);
      }
      this.cursor = 0;
      this.client = c;
      await this.online(c);
      await new Promise<void>((res) => c!.once("close", () => res()));
      this.client = null;
      if (!this.stopped) this.closes++;
      await sleep(200);
    }
  }

  private async online(c: MqttClient) {
    c.on("message", (topic, raw) => void this.onCommand(c, raw));
    await c.subscribeAsync(topics.command(this.deviceId), { qos: 1 });
    await c.publishAsync(
      topics.status(this.deviceId),
      JSON.stringify({
        v: PROTOCOL_VERSION,
        state: "online",
        device_id: this.deviceId,
        session_id: this.session,
        agent_version: "0.0.0-rotverify",
        ts: new Date().toISOString(),
        os: { hostname: this.deviceId },
        ...(this.credentialId ? { credential_id: this.credentialId } : {}),
      }),
      { qos: 1, retain: true },
    );
  }

  private async onCommand(c: MqttClient, raw: Buffer) {
    const parsed = commandPayloadSchema.safeParse(JSON.parse(raw.toString()));
    if (!parsed.success || parsed.data.type !== "rotate_credential") return;
    const cmd = parsed.data;
    const result = (status: string, extra: Record<string, unknown> = {}) =>
      c.publishAsync(
        topics.result(this.deviceId),
        JSON.stringify({ v: PROTOCOL_VERSION, id: cmd.id, device_id: this.deviceId, kind: "result", status, ...extra }),
        { qos: 1 },
      );

    const password = cmd.credential?.password ?? "";
    const entry: (typeof this.received)[number] = { id: cmd.id, password };
    this.received.push(entry);
    if (this.behaviour === "silent") return;
    if (this.behaviour === "reject") {
      // What an agent without rotate_credential answers.
      await result("rejected", {
        error_code: "invalid_command",
        error: 'unsupported type "rotate_credential"',
      });
      return;
    }
    // Before acknowledging, the broker must still refuse the new password
    // (a wrong password never disturbs this live session).
    entry.newRefusedBeforeAck = !(await accepts(this.deviceId, password, this.deviceId));
    this.pending = [{ id: cmd.id, password }, ...this.pending].slice(0, 3);
    this.cursor = 1;
    await result("completed");
  }

  async stop() {
    this.stopped = true;
    await this.client?.endAsync(true);
  }
}

async function migrationApplied(): Promise<boolean> {
  const rows = await prisma.$queryRaw<{ n: bigint }[]>`
    SELECT count(*) AS n FROM information_schema.columns
    WHERE table_name = 'devices' AND column_name = 'credential_rotation_state'`;
  return Number(rows[0]?.n ?? 0) > 0;
}

async function fullFlow() {
  console.log("\nPart 2: rotation through the real service code");
  if (!(await migrationApplied())) {
    console.log("  - skipped: apply the credential_rotation migration first (pnpm db:migrate)");
    return;
  }

  const { createTeam } = await import("../src/server/modules/teams/team.service");
  const { createEnrollmentToken, consumeEnrollmentToken, revokeToken } = await import(
    "../src/server/modules/tokens/token.service"
  );
  const { handleResult, handleStatus } = await import("../src/server/worker/handlers");
  const rotation = await import("../src/server/modules/devices/credential-rotation");

  const suffix = Date.now();
  const owner = await prisma.user.create({
    data: { email: `rotverify-${suffix}@test.local`, name: "Rotation verify" },
  });
  const team = await createTeam(owner.id, `Rotation Verify ${suffix}`);
  const actor = { userId: owner.id, teamId: team.id };

  const enroll = async (name: string) => {
    const created = await createEnrollmentToken(owner.id, team.id, name);
    const enrolled = await consumeEnrollmentToken(created.plaintextToken, { hostname: name });
    return { tokenId: created.tokenId, deviceId: enrolled.deviceId, password: enrolled.mqttPassword };
  };

  const agents: SimAgent[] = [];
  const tokens: string[] = [];
  let ingest: MqttClient | null = null;
  try {
    const [a, b, c, d] = [await enroll("rot-a"), await enroll("rot-b"), await enroll("rot-c"), await enroll("rot-d")];
    tokens.push(a.tokenId, b.tokenId, c.tokenId, d.tokenId);

    // This script's own ingest, so results reach the rotation code running
    // in this process. The worker, if running, ingests the same messages;
    // every transition is conditional, so the outcome is the same.
    ingest = await mqtt.connectAsync(url, {
      clientId: `zenstier-rotverify-${process.pid}`,
      username: process.env.MQTT_BACKEND_USERNAME,
      password: process.env.MQTT_BACKEND_PASSWORD,
      protocolVersion: 4,
      clean: true,
      ...tls,
    });
    ingest.on("message", (topic, raw) => {
      const id = topic.split("/")[1]!;
      const job = topic.endsWith("/status") ? handleStatus(id, raw) : handleResult(id, raw);
      void job.catch((err) => console.error("ingest failed", topic, err));
    });
    for (const x of [a, b, c, d]) {
      await ingest.subscribeAsync([topics.result(x.deviceId), topics.status(x.deviceId)], { qos: 1 });
    }

    const agentA = new SimAgent(a.deviceId, a.password, "ack");
    const agentB = new SimAgent(b.deviceId, b.password, "ack");
    const agentC = new SimAgent(c.deviceId, c.password, "reject");
    const agentD = new SimAgent(d.deviceId, d.password, "silent");
    agents.push(agentA, agentB, agentC, agentD);
    for (const agent of agents) void agent.run();

    const device = (deviceId: string) =>
      prisma.device.findUniqueOrThrow({ where: { deviceId } });
    const online = await waitFor(
      async () =>
        (await prisma.device.count({
          where: { deviceId: { in: agents.map((x) => x.deviceId) }, status: "ONLINE" },
        })) === 4,
      15_000,
    );
    check("all four simulated agents online", online);

    for (const x of [a, c, d]) {
      const { requested } = await rotation.requestCredentialRotation(actor, { deviceId: x.deviceId });
      check(`rotation requested for ${x === a ? "A" : x === c ? "C" : "D"}`, requested === 1);
    }
    const again = await rotation.requestCredentialRotation(actor, { deviceId: a.deviceId });
    check("a device already rotating is not requested twice", again.requested === 0);

    const settled = await waitFor(async () => {
      await rotation.runCredentialRotation();
      const [ra, rc] = [await device(a.deviceId), await device(c.deviceId)];
      return ra.credentialRotationState === "COMPLETED" && rc.credentialRotationState === "FAILED";
    }, 30_000, 500);
    check("A completes and C fails", settled);

    // A: the new agent.
    const ra = await device(a.deviceId);
    const sentA = agentA.received.at(-1);
    check("A received exactly one new password", agentA.received.length === 1 && !!sentA);
    check("A: new password refused until the agent acknowledged", sentA?.newRefusedBeforeAck === true);
    check("A: the switch dropped A's session once", agentA.closes === 1, `closes=${agentA.closes}`);
    check("A: agent connected with the new password", agentA.current === sentA?.password && agentA.credentialId === sentA?.id);
    check("A: DB records the completed rotation", !!ra.credentialRotatedAt && ra.credentialRotationId === sentA?.id);
    check("A: old password now refused", !(await accepts(a.deviceId, a.password, a.deviceId)));
    const token = await prisma.authToken.findUniqueOrThrow({ where: { id: a.tokenId } });
    check("A: token hash matches the new password", await bcrypt.compare(sentA!.password, token.mqttPasswordHash));
    // The state and the audit row are separate writes, possibly made by a
    // running worker rather than this process, so give the audit a moment.
    check(
      "A: DEVICE_CREDENTIAL_ROTATED audited",
      await waitFor(
        async () =>
          (await prisma.auditLog.count({
            where: { teamId: team.id, action: "DEVICE_CREDENTIAL_ROTATED", targetId: ra.id },
          })) > 0,
        5_000,
      ),
    );
    const audits = await prisma.auditLog.findMany({ where: { teamId: team.id } });

    // C: an agent that predates rotation.
    const rc = await device(c.deviceId);
    check("C: failure names the old agent", /does not support/.test(rc.credentialRotationError ?? ""));
    check("C: never disconnected", agentC.closes === 0);
    const sentC = agentC.received.at(-1);
    check("C: new password refused by the broker", !!sentC && !(await accepts(c.deviceId, sentC.password, c.deviceId)));

    // D: no acknowledgement. Move the deadline instead of waiting a minute.
    await rotation.runCredentialRotation(Date.now() + rotation.ACK_TIMEOUT_MS + 5_000);
    const rd = await device(d.deviceId);
    check("D: unacknowledged rotation fails", rd.credentialRotationState === "FAILED", `state=${rd.credentialRotationState}`);
    check("D: never disconnected", agentD.closes === 0);
    const sentD = agentD.received.at(-1);
    check("D: new password refused by the broker", !!sentD && !(await accepts(d.deviceId, sentD.password, d.deviceId)));

    // B: the bystander.
    const rb = await device(b.deviceId);
    check("B: untouched in the database", rb.credentialRotationState === null && rb.credentialRotatedAt === null);
    check("B: never disconnected", agentB.closes === 0 && agentB.received.length === 0);

    // Nothing durable or shared may hold a password.
    const secrets = [sentA, sentC, sentD].filter(Boolean).map((s) => s!.password);
    const dump = JSON.stringify(
      await prisma.device.findMany({ where: { teamId: team.id } }),
    ) + JSON.stringify(audits) + JSON.stringify(await prisma.command.findMany({ where: { teamId: team.id } }));
    const keys = await redis().keys("zenstier:*");
    const values = await Promise.all(
      keys.map((k) => redis().type(k).then((t) => (t === "string" ? redis().get(k) : null))),
    );
    check(
      "no password in devices, audit, commands or Redis",
      secrets.every((s) => !dump.includes(s) && !values.some((v) => v?.includes(s))),
    );

    // Old passwords of the devices that did not rotate still work. Last,
    // because a successful probe takes over the pinned client id.
    for (const agent of agents) await agent.stop();
    check("B: password still works", await accepts(b.deviceId, b.password, b.deviceId));
    check("C: old password still works", await accepts(c.deviceId, c.password, c.deviceId));
    check("D: old password still works", await accepts(d.deviceId, d.password, d.deviceId));
    check("A: new password works", await accepts(a.deviceId, sentA!.password, a.deviceId));
  } finally {
    for (const agent of agents) await agent.stop().catch(() => undefined);
    await ingest?.endAsync(true).catch(() => undefined);
    for (const id of tokens) await revokeToken(owner.id, team.id, id).catch(() => undefined);
    await prisma.team.delete({ where: { id: team.id } }).catch(() => undefined);
    await prisma.user.delete({ where: { id: owner.id } }).catch(() => undefined);
  }
}

async function main() {
  await brokerOnly();
  await fullFlow();
  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await dynsec.close();
  await prisma.$disconnect();
  redis().disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error("suite error:", e);
  process.exit(1);
});
