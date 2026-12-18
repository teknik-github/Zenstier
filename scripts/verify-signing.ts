/**
 * Signed-command suite (pnpm signing:verify), against the live broker and a
 * real Go agent in a throwaway container. Needs Docker, the broker and the
 * .env broker settings; touches no database.
 *
 * It generates a throwaway release key and two command-signing keys, builds
 * the agent from agent/ with that release key embedded, mints a throwaway
 * device credential, and runs the agent in a container (alpine) against the
 * broker. The server side is the real code: publishCommand signs through
 * COMMAND_SIGNING_* pointed at the throwaway files, and the certificate goes
 * out through the worker's pushCommandKeyIfNeeded.
 *
 * Then, publishing with the backend broker credential (what a leaked .env
 * gives an attacker), it proves the agent:
 *   - refuses everything until it holds a key, then takes the certificate;
 *   - runs commands the dashboard signed;
 *   - refuses unsigned, forged (attacker key under the right key id),
 *     signed-for-another-device, expired and far-future commands, and runs
 *     a replayed one only once;
 *   - drops a retained command delivered on (re)subscribe;
 *   - applies only signed terminal keystrokes, each once;
 *   - switches to a rotated key (higher serial) and refuses the old key and
 *     a rollback to the old certificate;
 *   - refuses exec under a local allow list the server cannot change.
 *
 *   SIGNING_VERIFY_KEEP=1 keeps the container and temp dir for inspection.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { appendFileSync, chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import mqtt, { type MqttClient } from "mqtt";

let passed = 0;
let failed = 0;
function expect(name: string, condition: boolean, detail = "") {
  if (condition) {
    passed++;
    console.log(`  ✓ ${name}`);
  } else {
    failed++;
    console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ""}`);
  }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const root = resolve(import.meta.dirname, "..");

type Result = { id: string; kind: string; status?: string; error_code?: string; error?: string; stdout?: string };
type Status = { state: string; capabilities?: string[]; command_key?: { key_id?: string; serial?: number }; os?: unknown };

async function main() {
  await import("dotenv/config");
  const tmp = mkdtempSync(join(tmpdir(), "zs-signing-"));
  chmodSync(tmp, 0o700);
  const keep = process.env.SIGNING_VERIFY_KEEP === "1";
  const suffix = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  const deviceId = `sigverify-${suffix}`;
  const container = `zenstier-sigverify-${suffix}`;
  const password = `zs-sig-${randomUUID()}-${randomUUID()}`;

  // ── keys ──
  const { certificateText, rawPublicKey, keyIdFor, seal, COMMAND_DOMAIN, FRAME_DOMAIN } = await import("../src/lib/command-signing");
  const pem = (k: KeyObject) => k.export({ format: "pem", type: "pkcs8" }) as string;
  const release = generateKeyPairSync("ed25519").privateKey;
  const keyA = generateKeyPairSync("ed25519").privateKey;
  const keyB = generateKeyPairSync("ed25519").privateKey;
  const attacker = generateKeyPairSync("ed25519").privateKey;
  const writeKey = (name: string, k: KeyObject) => {
    writeFileSync(join(tmp, name), pem(k), { mode: 0o600 });
    return join(tmp, name);
  };
  const certFor = (k: KeyObject, serial: number) => {
    const text = certificateText({ publicKey: rawPublicKey(k), serial, issuedAt: new Date() });
    return { cert: text, signature: sign(null, Buffer.from(text), release).toString("base64") };
  };
  const certA = certFor(keyA, 1);
  const certB = certFor(keyB, 2);
  writeFileSync(join(tmp, "a.cert.json"), JSON.stringify(certA));
  writeFileSync(join(tmp, "b.cert.json"), JSON.stringify(certB));
  const kidA = keyIdFor(rawPublicKey(keyA));
  const kidB = keyIdFor(rawPublicKey(keyB));
  process.env.COMMAND_SIGNING_KEY_FILE = writeKey("a.key", keyA);
  process.env.COMMAND_SIGNING_CERT_FILE = join(tmp, "a.cert.json");
  // The server checks certificates against the release key; point it at the
  // throwaway one instead of the install's agent/keys/agent-release.pub.
  writeFileSync(join(tmp, "release.pub"), rawPublicKey(release).toString("base64") + "\n");
  process.env.AGENT_RELEASE_PUBLIC_KEY_FILE = join(tmp, "release.pub");

  // Server modules read env at import, so only now.
  const { publishCommand } = await import("../src/server/infrastructure/mqtt/publisher");
  const { resetCommandSignerCache } = await import("../src/server/infrastructure/mqtt/command-signing");
  const { pushCommandKeyIfNeeded } = await import("../src/server/modules/devices/command-key");
  const { DEVICE_ROLE } = await import("../src/server/infrastructure/mqtt/roles");
  const { topics, PROTOCOL_VERSION } = await import("../src/lib/protocol");

  const url = process.env.MQTT_URL!;
  const caFile = process.env.MQTT_CA_FILE ? resolve(process.cwd(), process.env.MQTT_CA_FILE) : undefined;
  const tls = caFile ? { ca: [readFileSync(caFile)], rejectUnauthorized: true } : {};
  const brokerHost = process.env.AGENT_MQTT_HOST!;
  const brokerPort = Number(process.env.AGENT_MQTT_PORT ?? 8883);

  // ── agent binary with the throwaway release key ──
  console.log("building the agent with a throwaway release key…");
  const releasePub = rawPublicKey(release).toString("base64");
  const build = spawnSync("docker", [
    "run", "--rm", "-v", `${join(root, "agent")}:/src`, "-v", `${tmp}:/out`, "-w", "/src",
    "-v", "zenstier-gomod:/go/pkg/mod", "-v", "zenstier-gocache:/root/.cache/go-build",
    "-e", "CGO_ENABLED=0", "-e", "GOFLAGS=-buildvcs=false", "golang:alpine",
    "go", "build", "-trimpath", "-o", "/out/zenstier",
    "-ldflags", `-s -w -X github.com/zenstier/agent/internal/buildinfo.Version=0.0.0-sigverify -X github.com/zenstier/agent/internal/buildinfo.UpdatePublicKey=${releasePub}`,
    "./cmd/zenstier",
  ], { stdio: "inherit" });
  if (build.status !== 0) throw new Error("agent build failed");

  // ── broker fixtures ──
  const ctrlClient = await mqtt.connectAsync(url, {
    clientId: `zs-sig-verify-ctrl-${process.pid}`,
    username: process.env.MQTT_PROVISIONER_USERNAME ?? process.env.MQTT_ADMIN_USERNAME,
    password: process.env.MQTT_PROVISIONER_PASSWORD ?? process.env.MQTT_ADMIN_PASSWORD,
    protocolVersion: 4,
    clean: true,
    ...tls,
  });
  const RESPONSE = "$CONTROL/dynamic-security/v1/response";
  await ctrlClient.subscribeAsync(RESPONSE, { qos: 0 });
  const ctrl = (commands: Record<string, unknown>[]) =>
    new Promise<void>((res, rej) => {
      const t = setTimeout(() => rej(new Error("dynsec control timeout")), 5000);
      const on = (topic: string) => {
        if (topic !== RESPONSE) return;
        clearTimeout(t);
        ctrlClient.off("message", on);
        res();
      };
      ctrlClient.on("message", on);
      ctrlClient.publish("$CONTROL/dynamic-security/v1", JSON.stringify({ commands }), { qos: 1 });
    });
  await ctrl([{ command: "createClient", username: deviceId, password, clientid: deviceId, roles: [{ rolename: DEVICE_ROLE, priority: 0 }] }]);

  // The backend identity: what a leaked .env hands an attacker.
  const backend: MqttClient = await mqtt.connectAsync(url, {
    clientId: `zs-sig-verify-backend-${process.pid}`,
    username: process.env.MQTT_BACKEND_USERNAME,
    password: process.env.MQTT_BACKEND_PASSWORD,
    protocolVersion: 4,
    clean: true,
    ...tls,
  });
  const results: Result[] = [];
  const statuses: Status[] = [];
  const ptyOut: string[] = [];
  backend.on("message", (topic, payload) => {
    if (payload.length === 0) return;
    const msg = JSON.parse(payload.toString());
    if (topic === topics.result(deviceId)) results.push(msg);
    else if (topic === topics.status(deviceId)) statuses.push(msg);
    else if (topic.startsWith(`zenstier/${deviceId}/pty/`) && msg.t === "o") ptyOut.push(Buffer.from(msg.d, "base64").toString());
  });
  await backend.subscribeAsync([topics.result(deviceId), topics.status(deviceId), `zenstier/${deviceId}/pty/+/out`], { qos: 1 });

  const waitFor = async <T>(fn: () => T | undefined, ms = 15_000): Promise<T | undefined> => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      const v = fn();
      if (v !== undefined) return v;
      await sleep(100);
    }
    return undefined;
  };
  const finalFor = (id: string, ms?: number) => waitFor(() => results.find((r) => r.id === id && r.kind === "result"), ms);
  const rawPublish = (topic: string, body: string | Buffer, retain = false) =>
    backend.publishAsync(topic, body, { qos: 1, retain });
  const cmd = (id: string, extra: Record<string, unknown>) => ({
    v: PROTOCOL_VERSION, id, type: "exec", issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 60_000).toISOString(), timeout_sec: 20, ...extra,
  });
  const exec = (command: string) => {
    const id = `sig-${randomUUID()}`;
    return { id, payload: cmd(id, { command }) };
  };
  /** A signed command run to completion; returns its stdout. */
  const runSigned = async (command: string) => {
    const c = exec(command);
    await publishCommand(topics.command(deviceId), c.payload);
    return (await finalFor(c.id))?.stdout?.trim();
  };
  const latestOnline = () => [...statuses].reverse().find((s) => s.state === "online" && s.os);

  // ── agent container ──
  const confDir = join(tmp, "etc");
  mkdirSync(confDir, { mode: 0o700 });
  if (caFile) writeFileSync(join(confDir, "ca.crt"), readFileSync(caFile));
  const configPath = join(confDir, "config.yaml");
  writeFileSync(configPath, [
    "version: 1",
    `device_id: ${deviceId}`,
    "server_url: https://127.0.0.1:9",
    "mqtt:",
    `  host: ${brokerHost}`,
    `  port: ${brokerPort}`,
    `  username: ${deviceId}`,
    `  password: ${password}`,
    ...(caFile ? ["  ca_file: /etc/zenstier/ca.crt"] : []),
    "",
  ].join("\n"), { mode: 0o600 });
  const docker = (...args: string[]) => execFileSync("docker", args, { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
  docker("run", "-d", "--name", container, "--hostname", deviceId,
    "-v", `${confDir}:/etc/zenstier`, "-v", `${join(tmp, "zenstier")}:/usr/local/bin/zenstier:ro`,
    "--entrypoint", "/usr/local/bin/zenstier", "alpine:latest", "run", "--config", "/etc/zenstier/config.yaml");

  try {
    console.log("\nno key yet");
    const first = await waitFor(latestOnline, 30_000);
    expect("agent came online and announces signed_commands", Boolean(first?.capabilities?.includes("signed_commands")),
      JSON.stringify(first ?? docker("logs", "--tail", "20", container)));
    expect("it reports no command key", !first?.command_key?.key_id);
    {
      const c = exec("echo should-not-run");
      await publishCommand(topics.command(deviceId), c.payload);
      const r = await finalFor(c.id);
      expect("a signed command is refused while it holds no key", r?.error_code === "signature_invalid", JSON.stringify(r));
    }

    console.log("\nkey delivery");
    const before = statuses.length;
    await pushCommandKeyIfNeeded(deviceId, first?.command_key, first?.capabilities, { onConnect: true });
    const ack = await waitFor(() => results.find((r) => r.id.startsWith("ckey-") && r.kind === "result"));
    expect("update_command_key accepted (signed by the release key)", ack?.status === "completed", JSON.stringify(ack));
    const re = await waitFor(() => statuses.slice(before).find((s) => s.state === "online" && s.os && s.command_key?.key_id));
    expect("agent re-announces with the new key id", re?.command_key?.key_id === kidA, JSON.stringify(re?.command_key));
    expect("the key was persisted to the config", readFileSync(configPath, "utf8").includes(kidA));

    console.log("\nsigned commands");
    expect("a signed command runs", (await runSigned("echo signed-ok")) === "signed-ok");

    console.log("\nforgeries with the backend credential");
    {
      const c = exec("touch /tmp/pwned-unsigned");
      await rawPublish(topics.command(deviceId), JSON.stringify(c.payload));
      const r = await finalFor(c.id);
      expect("unsigned command refused (signature_invalid)", r?.error_code === "signature_invalid", JSON.stringify(r));
    }
    {
      const c = exec("touch /tmp/pwned-forged");
      const bytes = Buffer.from(JSON.stringify(c.payload));
      const env = seal(attacker, kidA, COMMAND_DOMAIN, deviceId, bytes);
      await rawPublish(topics.command(deviceId), JSON.stringify({ ...c.payload, zsig: env }));
      const r = await finalFor(c.id);
      expect("command signed by an attacker key under the real key id refused", r?.error_code === "signature_invalid", JSON.stringify(r));
    }
    {
      const c = exec("touch /tmp/pwned-other-device");
      const bytes = Buffer.from(JSON.stringify(c.payload));
      const env = seal(keyA, kidA, COMMAND_DOMAIN, "some-other-device", bytes);
      await rawPublish(topics.command(deviceId), JSON.stringify({ zsig: env }));
      const r = await finalFor(c.id);
      expect("command signed for another device refused", r?.error_code === "signature_invalid", JSON.stringify(r));
    }
    {
      const c = exec("touch /tmp/pwned-expired");
      c.payload.expires_at = new Date(Date.now() - 1000).toISOString();
      await rawPublish(topics.command(deviceId), JSON.stringify({ zsig: seal(keyA, kidA, COMMAND_DOMAIN, deviceId, Buffer.from(JSON.stringify(c.payload))) }));
      const r = await finalFor(c.id);
      expect("expired signed command refused", r?.error_code === "expired", JSON.stringify(r));
    }
    {
      const c = exec("touch /tmp/pwned-future");
      c.payload.expires_at = new Date(Date.now() + 3_600_000).toISOString();
      await rawPublish(topics.command(deviceId), JSON.stringify({ zsig: seal(keyA, kidA, COMMAND_DOMAIN, deviceId, Buffer.from(JSON.stringify(c.payload))) }));
      const r = await finalFor(c.id);
      expect("signed command valid for an hour refused", r?.error_code === "invalid_command", JSON.stringify(r));
    }
    {
      const c = exec("echo replay >> /tmp/replayed");
      const msg = JSON.stringify({ zsig: seal(keyA, kidA, COMMAND_DOMAIN, deviceId, Buffer.from(JSON.stringify(c.payload))) });
      await rawPublish(topics.command(deviceId), msg);
      await finalFor(c.id);
      await rawPublish(topics.command(deviceId), msg);
      await rawPublish(topics.command(deviceId), msg);
      await sleep(1500);
      expect("a replayed signed command ran once", (await runSigned("wc -l < /tmp/replayed")) === "1");
    }
    expect("none of the forged commands ran",
      (await runSigned("ls /tmp | grep -c pwned || true")) === "0");

    console.log("\nretained command");
    {
      docker("stop", "-t", "5", container);
      const signed = JSON.stringify({ zsig: seal(keyA, kidA, COMMAND_DOMAIN, deviceId, Buffer.from(JSON.stringify(exec("touch /tmp/pwned-retained").payload))) });
      await rawPublish(topics.command(deviceId), signed, true);
      const n = statuses.length;
      docker("start", container);
      await waitFor(() => statuses.slice(n).find((s) => s.state === "online" && s.os), 30_000);
      await sleep(1500);
      await rawPublish(topics.command(deviceId), "", true); // clear it
      expect("a validly signed but retained command was not run on resubscribe",
        (await runSigned("test -e /tmp/pwned-retained && echo ran || echo dropped")) === "dropped");
    }

    console.log("\nterminal frames");
    {
      const session = `sig-${randomUUID()}`;
      const open = { v: PROTOCOL_VERSION, id: `pty-${randomUUID()}`, type: "pty_open", issued_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 60_000).toISOString(), pty: { session_id: session, cols: 80, rows: 24 } };
      await publishCommand(topics.command(deviceId), open);
      const opened = await finalFor(open.id);
      expect("signed pty_open accepted", opened?.status === "completed", JSON.stringify(opened));
      const inTopic = topics.ptyIn(deviceId, session);
      const keys = (s: string) => ({ t: "i", d: Buffer.from(s).toString("base64") });
      await publishCommand(inTopic, keys("echo $((40+2))-signed\n"));
      await rawPublish(inTopic, JSON.stringify(keys("echo $((50+5))-unsigned\n")));
      const forged = Buffer.from(JSON.stringify({ ...keys("echo $((60+6))-forged\n"), seq: Date.now() * 1000 }));
      await rawPublish(inTopic, JSON.stringify({ zsig: seal(attacker, kidA, FRAME_DOMAIN, `pty/${deviceId}/${session}`, forged) }));
      // A signed frame captured and replayed: runs once.
      const replay = Buffer.from(JSON.stringify({ ...keys("echo $((70+7))-replay\n"), seq: Date.now() * 1000 + 999 }));
      const replayMsg = JSON.stringify({ zsig: seal(keyA, kidA, FRAME_DOMAIN, `pty/${deviceId}/${session}`, replay) });
      await rawPublish(inTopic, replayMsg);
      await rawPublish(inTopic, replayMsg);
      await sleep(2500);
      const screen = ptyOut.join("");
      const count = (s: string) => screen.split(s).length - 1;
      expect("signed keystrokes reach the shell", count("42-signed") >= 1, JSON.stringify(screen.slice(-300)));
      expect("unsigned keystrokes never reach the shell", count("55-unsigned") === 0 && !screen.includes("50+5"));
      expect("forged keystrokes never reach the shell", count("66-forged") === 0 && !screen.includes("60+6"));
      expect("a replayed keystroke frame is applied once", count("77-replay") === 1, `seen ${count("77-replay")}`);
      await publishCommand(inTopic, { t: "c" });
    }

    console.log("\nkey rotation");
    {
      process.env.COMMAND_SIGNING_KEY_FILE = writeKey("b.key", keyB);
      process.env.COMMAND_SIGNING_CERT_FILE = join(tmp, "b.cert.json");
      // The env module parsed process.env at import; point it at the new files.
      const { env } = await import("../src/server/config/env");
      (env as Record<string, unknown>).COMMAND_SIGNING_KEY_FILE = process.env.COMMAND_SIGNING_KEY_FILE;
      (env as Record<string, unknown>).COMMAND_SIGNING_CERT_FILE = process.env.COMMAND_SIGNING_CERT_FILE;
      resetCommandSignerCache();
      const n = statuses.length;
      // A heartbeat reporting the old key is enough.
      await pushCommandKeyIfNeeded(deviceId, { key_id: kidA, serial: 1 }, undefined, { onConnect: false });
      const re2 = await waitFor(() => statuses.slice(n).find((s) => s.command_key?.key_id === kidB));
      expect("agent switched to the rotated key (serial 2)", re2?.command_key?.serial === 2, JSON.stringify(re2?.command_key));
      expect("commands signed with the new key run", (await runSigned("echo rotated-ok")) === "rotated-ok");
      const c = exec("touch /tmp/pwned-oldkey");
      await rawPublish(topics.command(deviceId), JSON.stringify({ zsig: seal(keyA, kidA, COMMAND_DOMAIN, deviceId, Buffer.from(JSON.stringify(c.payload))) }));
      const r = await finalFor(c.id);
      expect("commands signed with the old key are refused", r?.error_code === "signature_invalid", JSON.stringify(r));
      const back = { v: PROTOCOL_VERSION, id: `ckey-${randomUUID()}`, type: "update_command_key", issued_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 60_000).toISOString(), command_key: certA };
      await rawPublish(topics.command(deviceId), JSON.stringify(back));
      const rb = await finalFor(back.id);
      expect("rollback to the older certificate refused", rb?.error_code === "command_key_invalid", JSON.stringify(rb));
      const forgedCert = (() => {
        const text = certificateText({ publicKey: rawPublicKey(attacker), serial: 99, issuedAt: new Date() });
        return { cert: text, signature: sign(null, Buffer.from(text), attacker).toString("base64") };
      })();
      const fc = { ...back, id: `ckey-${randomUUID()}`, command_key: forgedCert };
      await rawPublish(topics.command(deviceId), JSON.stringify(fc));
      const rf = await finalFor(fc.id);
      expect("certificate not signed by the release key refused", rf?.error_code === "command_key_invalid", JSON.stringify(rf));
    }

    console.log("\nlocal allow list");
    {
      docker("stop", "-t", "5", container);
      appendFileSync(configPath, "allow:\n  exec: false\n");
      const n = statuses.length;
      docker("start", container);
      await waitFor(() => statuses.slice(n).find((s) => s.state === "online" && s.os), 30_000);
      const c = exec("echo should-not-run");
      await publishCommand(topics.command(deviceId), c.payload);
      const r = await finalFor(c.id);
      expect("signed exec refused by the host's allow list (not_allowed)", r?.error_code === "not_allowed", JSON.stringify(r));
      const facts = { v: PROTOCOL_VERSION, id: `facts-${randomUUID()}`, type: "collect_facts", issued_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 60_000).toISOString() };
      await publishCommand(topics.command(deviceId), facts);
      const f = (await finalFor(facts.id, 60_000)) as (Result & { facts?: { integrity?: { allow?: { exec: boolean } } } }) | undefined;
      expect("facts still work and report exec off", f?.status === "completed" && f.facts?.integrity?.allow?.exec === false, JSON.stringify(f?.status));
    }
  } finally {
    if (!keep) {
      spawnSync("docker", ["rm", "-f", container], { stdio: "ignore" });
      await ctrl([{ command: "deleteClient", username: deviceId }]).catch(() => {});
      await rawPublish(topics.status(deviceId), "", true).catch(() => {});
      await rawPublish(topics.command(deviceId), "", true).catch(() => {});
      rmSync(tmp, { recursive: true, force: true });
    } else {
      console.log(`\nkept: container ${container}, dir ${tmp}`);
    }
    await backend.endAsync();
    await ctrlClient.endAsync();
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
