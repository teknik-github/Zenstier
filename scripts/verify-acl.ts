/**
 * Security test suite for the Mosquitto ACL model.
 *
 * Creates two throwaway device credentials and asserts that a device cannot
 * reach any topic but its own. Run after any change to roles.ts or
 * mosquitto.conf.
 */
import "dotenv/config";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import mqtt, { type MqttClient } from "mqtt";
import {
  CONNECTION_EVENTS_TOPIC,
  DEVICE_ROLE,
  IP_POLICY_CONTROL_TOPIC,
} from "../src/server/infrastructure/mqtt/roles";

const CONTROL = "$CONTROL/dynamic-security/v1";
const RESPONSE = "$CONTROL/dynamic-security/v1/response";
const A = "test-device-aaa";
const B = "test-device-bbb";
// Fresh per run: the observer below can read every zenstier/# topic
// (rotation passwords, terminal keystrokes), so a run that dies before its
// cleanup must not leave a credential anyone could guess. `pnpm
// dynsec:reconcile --fix` removes leftovers (every `test-` client and this role).
const PASS = randomBytes(24).toString("base64url");
const OBSERVER = "test-observer-zzz";
const OBSERVER_ROLE = "zenstier-acltest-observer";

const url = process.env.MQTT_URL!;
const ca = process.env.MQTT_CA_FILE
  ? [readFileSync(resolve(process.cwd(), process.env.MQTT_CA_FILE))]
  : undefined;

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

async function admin(): Promise<MqttClient> {
  const c = await mqtt.connectAsync(url, {
    clientId: "zenstier-acltest-admin",
    username: process.env.MQTT_ADMIN_USERNAME,
    password: process.env.MQTT_ADMIN_PASSWORD,
    protocolVersion: 4,
    clean: true,
    ...(ca ? { ca, rejectUnauthorized: true } : {}),
  });
  await c.subscribeAsync(RESPONSE, { qos: 0 });
  return c;
}

function ctrl(c: MqttClient, commands: Record<string, unknown>[]) {
  return new Promise<void>((res, rej) => {
    const t = setTimeout(() => rej(new Error("control timeout")), 5000);
    const on = (topic: string) => {
      if (topic !== RESPONSE) return;
      clearTimeout(t);
      c.off("message", on);
      res();
    };
    c.on("message", on);
    c.publish(CONTROL, JSON.stringify({ commands }), { qos: 1 });
  });
}

async function deviceClient(id: string): Promise<MqttClient> {
  return mqtt.connectAsync(url, {
    clientId: id,
    username: id,
    password: PASS,
    protocolVersion: 4,
    clean: true,
    ...(ca ? { ca, rejectUnauthorized: true } : {}),
  });
}

/** A denied SUBSCRIBE returns granted QoS 128 rather than erroring. */
async function subscribeAllowed(c: MqttClient, topic: string) {
  try {
    const granted = await c.subscribeAsync(topic, { qos: 1 });
    return granted.every((g) => g.qos !== 128);
  } catch {
    return false;
  }
}

/**
 * A denied PUBLISH at QoS 1 is silently dropped by Mosquitto (3.1.1 has no
 * negative ack), so we verify by round-trip: the backend account listens and
 * we assert nothing arrives.
 */
async function publishReaches(
  listener: MqttClient,
  publisher: MqttClient,
  topic: string,
): Promise<boolean> {
  const marker = `probe-${Date.now()}-${Math.random()}`;
  return new Promise((res) => {
    const timer = setTimeout(() => {
      listener.off("message", on);
      res(false);
    }, 1200);
    const on = (t: string, p: Buffer) => {
      if (t === topic && p.toString() === marker) {
        clearTimeout(timer);
        listener.off("message", on);
        res(true);
      }
    };
    listener.on("message", on);
    publisher.publish(topic, marker, { qos: 1 });
  });
}

let adminClient: MqttClient | null = null;
let cleaning: Promise<void> | null = null;

/**
 * Removes every throwaway credential and the observer role. Runs on success,
 * failure and Ctrl-C alike; each delete tolerates "not found".
 */
function cleanup(): Promise<void> {
  cleaning ??= (async () => {
    const adm = adminClient ?? (await admin().catch(() => null));
    if (!adm) {
      console.error("cleanup: could not reach the broker as admin; run `pnpm dynsec:reconcile --fix`");
      return;
    }
    for (const username of [A, B, OBSERVER]) {
      await ctrl(adm, [{ command: "deleteClient", username }]).catch(() => undefined);
    }
    await ctrl(adm, [{ command: "deleteRole", rolename: OBSERVER_ROLE }]).catch(() => undefined);
    await adm.endAsync().catch(() => undefined);
  })();
  return cleaning;
}

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, () => {
    console.error(`\n${signal}: removing test credentials`);
    void cleanup().finally(() => process.exit(130));
  });
}

async function main() {
  const adm = await admin();
  adminClient = adm;
  for (const id of [A, B]) {
    await ctrl(adm, [
      {
        command: "createClient",
        username: id,
        password: PASS,
        clientid: id,
        roles: [{ rolename: DEVICE_ROLE, priority: 0 }],
      },
    ]);
    await ctrl(adm, [{ command: "setClientPassword", username: id, password: PASS }]);
  }

  // A throwaway observer with read access to everything under zenstier/#,
  // so the suite can prove that a *denied* publish never reaches the broker.
  // The production server role deliberately cannot subscribe to command
  // topics, so it is unsuitable as a listener here.
  await ctrl(adm, [
    {
      command: "createRole",
      rolename: OBSERVER_ROLE,
      acls: [
        { acltype: "subscribePattern", topic: "zenstier/#", priority: 0, allow: true },
        { acltype: "publishClientReceive", topic: "zenstier/#", priority: 0, allow: true },
        { acltype: "subscribePattern", topic: CONNECTION_EVENTS_TOPIC, priority: 0, allow: true },
        { acltype: "publishClientReceive", topic: CONNECTION_EVENTS_TOPIC, priority: 0, allow: true },
      ],
    },
  ]);
  await ctrl(adm, [
    {
      command: "createClient",
      username: OBSERVER,
      password: PASS,
      roles: [{ rolename: OBSERVER_ROLE, priority: 0 }],
    },
  ]);
  await ctrl(adm, [
    { command: "setClientPassword", username: OBSERVER, password: PASS },
  ]);

  const server = await mqtt.connectAsync(url, {
    clientId: "zenstier-acltest-observer",
    username: OBSERVER,
    password: PASS,
    protocolVersion: 4,
    clean: true,
    ...(ca ? { ca, rejectUnauthorized: true } : {}),
  });
  await server.subscribeAsync(["zenstier/#", CONNECTION_EVENTS_TOPIC], { qos: 1 });

  const a = await deviceClient(A);

  console.log("\nALLOWED operations:");
  check("subscribe own command topic", await subscribeAllowed(a, `zenstier/${A}/command`));
  check("publish own result topic", await publishReaches(server, a, `zenstier/${A}/result`));
  check("publish own status topic", await publishReaches(server, a, `zenstier/${A}/status`));
  check("subscribe own terminal input", await subscribeAllowed(a, `zenstier/${A}/pty/+/in`));
  check("publish own terminal output", await publishReaches(server, a, `zenstier/${A}/pty/sess-0001/out`));
  check("subscribe own log session input", await subscribeAllowed(a, `zenstier/${A}/logs/+/in`));
  check("publish own log frames", await publishReaches(server, a, `zenstier/${A}/logs/logs-0001/out`));

  console.log("\nDENIED operations (isolation):");
  check("subscribe ANOTHER device's command topic", !(await subscribeAllowed(a, `zenstier/${B}/command`)));
  check("subscribe wildcard zenstier/+/command", !(await subscribeAllowed(a, "zenstier/+/command")));
  check("subscribe wildcard zenstier/#", !(await subscribeAllowed(a, "zenstier/#")));
  check("subscribe root wildcard #", !(await subscribeAllowed(a, "#")));
  check("subscribe $SYS/#", !(await subscribeAllowed(a, "$SYS/#")));
  check("subscribe dynsec response topic", !(await subscribeAllowed(a, RESPONSE)));
  check("subscribe broker connection events", !(await subscribeAllowed(a, CONNECTION_EVENTS_TOPIC)));
  check("subscribe address-policy responses", !(await subscribeAllowed(a, `${IP_POLICY_CONTROL_TOPIC}/response`)));
  check("subscribe ANOTHER device's result topic", !(await subscribeAllowed(a, `zenstier/${B}/result`)));
  check("subscribe ANOTHER device's terminal input", !(await subscribeAllowed(a, `zenstier/${B}/pty/+/in`)));
  check("subscribe wildcard terminal input", !(await subscribeAllowed(a, "zenstier/+/pty/+/in")));
  check("subscribe ANOTHER device's terminal output", !(await subscribeAllowed(a, `zenstier/${B}/pty/+/out`)));
  check("subscribe ANOTHER device's log session input", !(await subscribeAllowed(a, `zenstier/${B}/logs/+/in`)));
  check("subscribe wildcard log session input", !(await subscribeAllowed(a, "zenstier/+/logs/+/in")));
  check("subscribe ANOTHER device's log frames", !(await subscribeAllowed(a, `zenstier/${B}/logs/+/out`)));
  check("subscribe OWN log frames (server-bound)", !(await subscribeAllowed(a, `zenstier/${A}/logs/+/out`)));

  console.log("\nDENIED publishes (command injection):");
  check("publish to OWN command topic", !(await publishReaches(server, a, `zenstier/${A}/command`)));
  check("publish to ANOTHER device's command topic", !(await publishReaches(server, a, `zenstier/${B}/command`)));
  check("publish to ANOTHER device's result topic", !(await publishReaches(server, a, `zenstier/${B}/result`)));
  check("publish to broadcast command topic", !(await publishReaches(server, a, "zenstier/broadcast/g1/command")));
  check("publish keystrokes to OWN terminal input", !(await publishReaches(server, a, `zenstier/${A}/pty/sess-0001/in`)));
  check("publish keystrokes to ANOTHER device's terminal", !(await publishReaches(server, a, `zenstier/${B}/pty/sess-0001/in`)));
  check("forge ANOTHER device's terminal output", !(await publishReaches(server, a, `zenstier/${B}/pty/sess-0001/out`)));
  check("forge a broker connection event", !(await publishReaches(server, a, CONNECTION_EVENTS_TOPIC)));
  check("publish keepalive/close to OWN log session input", !(await publishReaches(server, a, `zenstier/${A}/logs/logs-0001/in`)));
  check("close ANOTHER device's log session", !(await publishReaches(server, a, `zenstier/${B}/logs/logs-0001/in`)));
  check("forge ANOTHER device's log frames", !(await publishReaches(server, a, `zenstier/${B}/logs/logs-0001/out`)));

  console.log("\nBackend data-plane identity (log sessions):");
  const backend = await mqtt.connectAsync(url, {
    clientId: `zenstier-acltest-backend-${process.pid}`,
    username: process.env.MQTT_BACKEND_USERNAME,
    password: process.env.MQTT_BACKEND_PASSWORD,
    protocolVersion: 4,
    clean: true,
    ...(ca ? { ca, rejectUnauthorized: true } : {}),
  });
  check("backend may subscribe to every device's log frames", await subscribeAllowed(backend, "zenstier/+/logs/+/out"));
  check("backend may send log keepalive/close", await publishReaches(server, backend, `zenstier/${A}/logs/logs-0001/in`));
  check("backend cannot forge a device's log frames", !(await publishReaches(server, backend, `zenstier/${A}/logs/logs-0001/out`)));
  await backend.endAsync();

  console.log("\nRevocation kills the LIVE session:");
  const wasConnected = a.connected;
  const closed = new Promise<boolean>((res) => {
    const t = setTimeout(() => res(false), 4000);
    a.once("close", () => {
      clearTimeout(t);
      res(true);
    });
  });
  await ctrl(adm, [{ command: "deleteClient", username: A }]);
  const kicked = await closed;
  check("live session terminated by deleteClient", wasConnected && kicked);

  a.end(true);
  await server.endAsync();
}

main()
  .then(
    () => 0,
    (e) => {
      console.error("suite error:", e);
      return 1;
    },
  )
  .then(async (code) => {
    await cleanup();
    console.log(`\n${failed === 0 && code === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
    process.exit(failed === 0 && code === 0 ? 0 : 1);
  });
