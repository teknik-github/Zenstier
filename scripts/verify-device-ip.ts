/**
 * Live test of device source-address restrictions (pnpm deviceip:verify).
 *
 * Needs the broker running with the zenstier-ip-policy plugin loaded before
 * dynamic security (infra/mosquitto/Dockerfile), the device_ip_policy
 * migration applied, Postgres and Redis. Point it elsewhere with the usual
 * env vars (MQTT_URL, MQTT_CA_FILE, MQTT_*_USERNAME/PASSWORD, DATABASE_URL,
 * REDIS_URL), which override .env.
 *
 * A throwaway team enrolls two devices through the normal enrollment path.
 * The script runs its own copy of the worker's event ingest, so it works
 * with or without the real worker (which, if running, records the same
 * events; every check tolerates that).
 *
 * The test client's address is whatever the broker sees (in Docker setups
 * usually the bridge gateway). "Disallowed" is proven by restricting a device
 * to a range that excludes that address, "allowed" by one that includes it,
 * so one source address is enough.
 */
import "dotenv/config";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { randomBytes } from "node:crypto";
import mqtt, { type MqttClient } from "mqtt";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { redis } from "../src/server/infrastructure/events/bus";
import { env } from "../src/server/config/env";
import { dynsec, ipPolicyControl } from "../src/server/infrastructure/mqtt/dynsec";
import { CONNECTION_EVENTS_TOPIC } from "../src/server/infrastructure/mqtt/roles";
import { clientAddress } from "../src/server/infrastructure/net/client-ip";
import { parseConnectionEvent, type ConnectionEvent } from "../src/lib/broker-connection-event";
import { normalizeIp } from "../src/lib/ip";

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
    console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitFor(what: () => boolean | Promise<boolean>, ms: number, step = 100) {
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

/** Connects once; null when the broker refuses. */
async function tryConnect(username: string, password: string, clientId: string): Promise<MqttClient | null> {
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

function closed(c: MqttClient | null, ms: number): Promise<number | null> {
  const started = Date.now();
  return new Promise((res) => {
    if (!c) return res(null);
    const t = setTimeout(() => res(null), ms);
    c.once("close", () => {
      clearTimeout(t);
      res(Date.now() - started);
    });
  });
}

/** An address that is certainly not `ip`, in a documentation range. */
function otherRange(ip: string): string {
  return ip.includes(":") ? "2001:db8:dead::/48" : ip.startsWith("192.0.2.") ? "198.51.100.0/24" : "192.0.2.0/24";
}

async function main() {
  const { createTeam } = await import("../src/server/modules/teams/team.service");
  const { createEnrollmentToken, consumeEnrollmentToken, hashToken } = await import(
    "../src/server/modules/tokens/token.service"
  );
  const policy = await import("../src/server/modules/devices/ip-policy");
  const { handleConnectionEvent } = await import("../src/server/modules/devices/ip-observations");
  const { receiveFromAgent, TransferError } = await import("../src/server/modules/transfers/transfer.service");

  console.log("\nPreflight");
  let status: Record<string, unknown>;
  try {
    status = await policy.brokerPluginStatus();
  } catch (err) {
    check("broker has the zenstier-ip-policy plugin", false, String(err));
    return;
  }
  check(
    "broker has the zenstier-ip-policy plugin",
    status.plugin === "zenstier-ip-policy",
    JSON.stringify(status),
  );
  const exempt = Array.isArray(status.exemptUsernames) ? (status.exemptUsernames as string[]) : [];
  check(
    "backend identities are exempt in the plugin",
    exempt.includes(env.MQTT_BACKEND_USERNAME) && exempt.includes(env.MQTT_PROVISIONER_USERNAME),
    `exempt: ${exempt.join(", ")}`,
  );

  const suffix = `${Date.now()}-${randomBytes(2).toString("hex")}`;
  const owner = await prisma.user.create({
    data: { email: `deviceip-${suffix}@test.local`, name: "Device IP verify" },
  });
  const team = await createTeam(owner.id, `Device IP Verify ${suffix}`);
  const actor = { userId: owner.id, teamId: team.id };
  const saver = { ip: "203.0.113.200", trusted: true };

  const clients: MqttClient[] = [];
  const usernames: string[] = [];
  const events: ConnectionEvent[] = [];
  const originalProxies = env.TRUSTED_PROXIES;
  let storedKey: string | null = null;

  try {
    const enroll = async (name: string) => {
      const created = await createEnrollmentToken(owner.id, team.id, name);
      const enrolled = await consumeEnrollmentToken(created.plaintextToken, { hostname: name });
      usernames.push(enrolled.deviceId);
      const device = await prisma.device.findUniqueOrThrow({ where: { deviceId: enrolled.deviceId } });
      return { pk: device.id, id: enrolled.deviceId, password: enrolled.mqttPassword };
    };
    const A = await enroll("deviceip-a");
    const B = await enroll("deviceip-b");

    for (const metric of ["NEW_DEVICE_IP", "DEVICE_IP_BLOCKED"] as const) {
      await prisma.alertRule.create({
        data: { teamId: team.id, userId: owner.id, name: `verify ${metric}`, metric, threshold: 1, forMinutes: 1 },
      });
    }

    // This script's own ingest of the plugin's events, as the worker does.
    const ingest = await mqtt.connectAsync(url, {
      clientId: `zenstier-deviceip-verify-${process.pid}`,
      username: env.MQTT_BACKEND_USERNAME,
      password: env.MQTT_BACKEND_PASSWORD,
      protocolVersion: 4,
      clean: true,
      ...tls,
    });
    clients.push(ingest);
    const granted = await ingest.subscribeAsync(CONNECTION_EVENTS_TOPIC, { qos: 1 });
    check(
      "server identity may subscribe to connection events (dynsec:seed ran)",
      granted.every((g) => g.qos !== 128),
    );
    ingest.on("message", (topic, raw) => {
      if (topic !== CONNECTION_EVENTS_TOPIC) return;
      const event = parseConnectionEvent(raw);
      if (!event || !usernames.includes(event.username)) return;
      events.push(event);
      void handleConnectionEvent(event).catch((err) => console.error("ingest failed", err));
    });
    const held = async () => {
      const [r] = await ipPolicyControl.send([{ command: "listPolicies" }]);
      return (r?.data as { policies?: { username: string; cidrs: string[] }[] })?.policies ?? [];
    };
    const eventFor = (username: string, kind: ConnectionEvent["kind"]) =>
      events.find((e) => e.username === username && e.kind === kind);

    console.log("\nObservation");
    const a1 = await tryConnect(A.id, A.password, A.id);
    check("device A connects while unrestricted", !!a1);
    await waitFor(() => !!eventFor(A.id, "connect"), 3_000);
    const connectEvent = eventFor(A.id, "connect");
    check("broker published A's connection with its source address", !!connectEvent?.address, JSON.stringify(connectEvent));
    const observed = connectEvent?.address ? normalizeIp(connectEvent.address) : null;
    if (!observed) throw new Error("no observed address; cannot continue");
    console.log(`    (the broker sees this client as ${observed})`);
    await waitFor(async () => {
      const d = await prisma.device.findUnique({ where: { id: A.pk } });
      return d?.lastBrokerIp === observed;
    }, 3_000);
    const aRow = await prisma.device.findUniqueOrThrow({ where: { id: A.pk } });
    check("worker logic recorded lastBrokerIp", aRow.lastBrokerIp === observed && !!aRow.lastBrokerIpAt);
    const obs = await prisma.deviceIpObservation.findUnique({ where: { deviceId_ip: { deviceId: A.pk, ip: observed } } });
    check("address history row written", (obs?.connectCount ?? 0) >= 1);
    check(
      "first address is a baseline, not a 'new address' event",
      (await prisma.auditLog.count({ where: { teamId: team.id, action: "DEVICE_IP_CHANGED" } })) === 0,
    );

    const b1 = await tryConnect(B.id, B.password, B.id);
    check("device B connects", !!b1);
    let bClosed = false;
    b1?.on("close", () => (bClosed = true));
    if (a1) clients.push(a1);
    if (b1) clients.push(b1);
    await waitFor(async () => (await prisma.device.findUnique({ where: { id: B.pk } }))?.lastBrokerIp === observed, 3_000);

    console.log("\nSelf-lockout guard");
    const outside = otherRange(observed);
    let guard: unknown = null;
    try {
      await policy.updateDeviceIpPolicy(actor, { deviceId: A.id, inherit: false, allowlist: outside, confirmLockout: false }, saver);
    } catch (err) {
      guard = err;
    }
    check(
      "saving a list without the device's current address needs confirmation",
      guard instanceof policy.DeviceIpPolicyError && guard.needsConfirmation && guard.message.includes(observed),
      String(guard),
    );
    check(
      "nothing was saved or pushed",
      (await prisma.device.findUniqueOrThrow({ where: { id: A.pk } })).ipPolicyInherit === true,
    );

    console.log("\nEnforcement at the broker");
    const aGone = closed(a1, 5_000);
    const started = Date.now();
    const saved = await policy.updateDeviceIpPolicy(
      actor,
      { deviceId: A.id, inherit: false, allowlist: outside, confirmLockout: true },
      saver,
    );
    const pushedAfter = Date.now() - started;
    check("confirmed save is pushed to the broker", saved.broker.applied, saved.broker.error);
    check("broker reports the live session it dropped", saved.broker.kicked === 1, `kicked=${saved.broker.kicked}`);
    const kickMs = await aGone;
    check("A's live session is dropped", kickMs !== null);
    console.log(
      `    (save→broker answered ${pushedAfter} ms, save→socket closed ${kickMs} ms` +
        (kickMs !== null ? `, broker answer→socket closed ≤${Math.max(0, kickMs - pushedAfter)} ms)` : ")"),
    );
    await waitFor(() => !!eventFor(A.id, "kicked"), 3_000);
    check("kick published as an event", !!eventFor(A.id, "kicked"));

    const refused = await tryConnect(A.id, A.password, A.id);
    check("A with the right password is refused from a disallowed address", refused === null);
    if (refused) await refused.endAsync(true);
    await waitFor(() => !!eventFor(A.id, "blocked"), 3_000);
    check("refusal published as an event", eventFor(A.id, "blocked")?.reason === "not_listed");
    check(
      "A wrong password from a disallowed address gets the same answer",
      (await tryConnect(A.id, "wrong-password-xyz", A.id)) === null,
    );
    await waitFor(
      async () =>
        (await prisma.auditLog.count({
          where: { teamId: team.id, action: "DEVICE_CONNECTION_BLOCKED", targetId: A.pk },
        })) >= 2,
      3_000,
    );
    const blockedAudits = await prisma.auditLog.findMany({
      where: { teamId: team.id, action: "DEVICE_CONNECTION_BLOCKED", targetId: A.pk },
    });
    const meta = (r: (typeof blockedAudits)[number]) => r.metadata as Record<string, unknown>;
    check("kick audited", blockedAudits.some((r) => meta(r).kicked === true));
    check("refusal audited (broker, password not verified)", blockedAudits.some((r) => meta(r).channel === "broker" && meta(r).kicked === false && meta(r).credentialVerified === false));
    await waitFor(
      async () =>
        (await prisma.auditLog.count({
          where: { teamId: team.id, action: "ALERT_FIRED", metadata: { path: ["metric"], equals: "DEVICE_IP_BLOCKED" } },
        })) >= 1,
      3_000,
    );
    check(
      "DEVICE_IP_BLOCKED alert fired",
      (await prisma.auditLog.count({
        where: { teamId: team.id, action: "ALERT_FIRED", metadata: { path: ["metric"], equals: "DEVICE_IP_BLOCKED" } },
      })) >= 1,
    );
    const blockedObs = await prisma.deviceIpObservation.findUnique({ where: { deviceId_ip: { deviceId: A.pk, ip: observed } } });
    check("refusal counted in the address history", (blockedObs?.blockedCount ?? 0) >= 1);

    check("device B was never disconnected", !bClosed);
    const server = await tryConnect(env.MQTT_BACKEND_USERNAME, env.MQTT_BACKEND_PASSWORD, `zenstier-deviceip-srv-${process.pid}`);
    check("server identity still connects", !!server);
    if (server) await server.endAsync(true);
    let protectedRefused = false;
    try {
      await policy.pushBrokerPolicies([{ username: env.MQTT_BACKEND_USERNAME, cidrs: ["192.0.2.1"] }]);
    } catch (err) {
      protectedRefused = /protected/i.test(String(err));
    }
    check("the plugin refuses a policy for a backend identity", protectedRefused);
    let provRefused = false;
    try {
      await policy.pushBrokerPolicies([{ username: env.MQTT_PROVISIONER_USERNAME, cidrs: ["192.0.2.1"] }]);
    } catch (err) {
      provRefused = /protected/i.test(String(err));
    }
    check("…and for the provisioner", provRefused);

    const allowSaved = await policy.updateDeviceIpPolicy(
      actor,
      { deviceId: A.id, inherit: false, allowlist: `${observed}${observed.includes(":") ? "/128" : "/32"}`, confirmLockout: false },
      saver,
    );
    check("a list containing the current address saves without confirmation", allowSaved.broker.applied);
    const a2 = await tryConnect(A.id, A.password, A.id);
    check("A connects from an allowed address", !!a2);
    if (a2) clients.push(a2);

    console.log("\nTeam default");
    let teamGuard: unknown = null;
    try {
      await policy.updateTeamDeviceIpPolicy(actor, { allowlist: outside, confirmLockout: false }, saver);
    } catch (err) {
      teamGuard = err;
    }
    check(
      "a team default excluding an inheriting device's address needs confirmation",
      teamGuard instanceof policy.DeviceIpPolicyError && teamGuard.needsConfirmation,
      String(teamGuard),
    );
    const teamSaved = await policy.updateTeamDeviceIpPolicy(actor, { allowlist: `${observed}`, confirmLockout: false }, saver);
    check("team default including the address applies to inheriting devices", teamSaved.broker.applied && teamSaved.devices === 1);
    check("broker holds B's inherited list", (await held()).some((p) => p.username === B.id && p.cidrs.length === 1));
    check("B stays connected through a list that includes it", !bClosed && (teamSaved.broker.kicked ?? 0) === 0);
    const C = await enroll("deviceip-c");
    check(
      "a device enrolled under a team default is restricted at the broker before it first connects",
      (await held()).some((p) => p.username === C.id && p.cidrs.length === 1),
    );

    console.log("\nNew address alert");
    // A synthetic event through the worker's handler: the broker path is
    // proven above, and one test client cannot arrive from two addresses.
    const synthetic = observed.includes(":") ? "2001:db8:beef::7" : "198.51.100.77";
    const fake = parseConnectionEvent(
      JSON.stringify({ v: 1, event: "connect", username: B.id, clientid: B.id, address: synthetic, ts: Date.now() / 1000 }),
    )!;
    await handleConnectionEvent(fake);
    await handleConnectionEvent(fake);
    const changed = await prisma.auditLog.findMany({ where: { teamId: team.id, action: "DEVICE_IP_CHANGED", targetId: B.pk } });
    check(
      "a second address is audited as DEVICE_IP_CHANGED with the previous one",
      changed.length >= 1 && (changed[0]!.metadata as Record<string, unknown>).previousIp === observed,
    );
    const newIpAlerts = await prisma.auditLog.count({
      where: { teamId: team.id, action: "ALERT_FIRED", metadata: { path: ["metric"], equals: "NEW_DEVICE_IP" } },
    });
    check("NEW_DEVICE_IP alert fired exactly once for a repeated event", newIpAlerts === 1, `fired ${newIpAlerts}`);
    // That address is outside B's inherited list, so the handler re-pushed
    // B's policy, which keeps B's real session (its address is allowed).
    await sleep(500);
    check("drift handling did not drop B's allowed session", !bClosed);
    await policy.updateTeamDeviceIpPolicy(actor, { allowlist: "", confirmLockout: false }, saver);

    console.log("\nAgent HTTP (file transfer)");
    env.TRUSTED_PROXIES = "1";
    const mkTransfer = async () => {
      const token = randomBytes(24).toString("base64url");
      const command = await prisma.command.create({
        data: {
          userId: owner.id,
          teamId: team.id,
          deviceId: A.pk,
          correlationId: `deviceip-${randomBytes(6).toString("hex")}`,
          command: "file_get /etc/hostname",
          status: "DISPATCHED",
        },
      });
      const t = await prisma.fileTransfer.create({
        data: {
          teamId: team.id,
          userId: owner.id,
          deviceId: A.pk,
          commandId: command.id,
          direction: "PULL",
          remotePath: "/etc/hostname",
          tokenHash: hashToken(token),
          expiresAt: new Date(Date.now() + 10 * 60_000),
        },
      });
      return { id: t.id, token };
    };
    const body = () => new Blob(["hello\n"]).stream();
    const status403 = async (t: { id: string; token: string }, xff: string) => {
      try {
        const stored = await receiveFromAgent(t.id, t.token, body(), clientAddress(new Headers({ "x-forwarded-for": xff })));
        storedKey = (await prisma.fileTransfer.findUnique({ where: { id: t.id } }))?.storageKey ?? null;
        return stored ? 201 : 0;
      } catch (err) {
        if (err instanceof TransferError) return err.status;
        throw err;
      }
    };
    const t1 = await mkTransfer();
    check("transfer from a disallowed (verified) address is refused", (await status403(t1, "203.0.113.50")) === 403);
    check(
      "…without spending the token",
      (await prisma.fileTransfer.findUniqueOrThrow({ where: { id: t1.id } })).tokenUsedAt === null,
    );
    env.TRUSTED_PROXIES = "";
    check("transfer from an unverifiable address is refused (no TRUSTED_PROXIES)", (await status403(t1, observed)) === 403);
    env.TRUSTED_PROXIES = "1";
    check("transfer from the allowed address succeeds", (await status403(t1, observed)) === 201);
    await waitFor(
      async () =>
        (await prisma.auditLog.count({
          where: { teamId: team.id, action: "DEVICE_CONNECTION_BLOCKED", metadata: { path: ["channel"], equals: "http" } },
        })) >= 1,
      3_000,
    );
    check(
      "HTTP refusal audited",
      (await prisma.auditLog.count({
        where: { teamId: team.id, action: "DEVICE_CONNECTION_BLOCKED", metadata: { path: ["channel"], equals: "http" } },
      })) >= 1,
    );

    console.log("\nReconciliation");
    await policy.pushBrokerPolicies([{ username: A.id, cidrs: [] }]);
    const orphan = `deviceip-orphan-${suffix}`;
    await policy.pushBrokerPolicies([{ username: orphan, cidrs: ["192.0.2.9"] }]);
    const sync = await policy.syncBrokerPolicies();
    check("sync restores a policy the broker lost", sync.set >= 1);
    check("sync clears a policy with no device behind it", sync.cleared >= 1);
    const afterHeld = await held();
    check(
      "broker matches the database",
      afterHeld.some((p) => p.username === A.id) && !afterHeld.some((p) => p.username === orphan),
    );
    check("device B was never disconnected", !bClosed);
  } finally {
    env.TRUSTED_PROXIES = originalProxies;
    for (const c of clients) await c.endAsync(true).catch(() => undefined);
    if (usernames.length) {
      await policy
        .pushBrokerPolicies(usernames.map((u) => ({ username: u, cidrs: [] })))
        .catch(() => undefined);
      await dynsec
        .send(usernames.map((u) => ({ command: "deleteClient", username: u })))
        .catch(() => undefined);
    }
    if (storedKey) {
      const { removeStored } = await import("../src/server/modules/transfers/storage");
      await removeStored(storedKey).catch(() => undefined);
    }
    await prisma.team.delete({ where: { id: team.id } }).catch(() => undefined);
    await prisma.user.delete({ where: { id: owner.id } }).catch(() => undefined);
  }
}

main()
  .catch((err) => {
    failed++;
    console.error(err);
  })
  .finally(async () => {
    console.log(`\n${passed} passed, ${failed} failed`);
    await dynsec.close().catch(() => undefined);
    await ipPolicyControl.close().catch(() => undefined);
    redis().disconnect();
    await prisma.$disconnect();
    process.exit(failed ? 1 : 0);
  });
