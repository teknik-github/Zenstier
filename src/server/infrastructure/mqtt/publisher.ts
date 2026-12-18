import "server-only";
import mqtt, { type MqttClient } from "mqtt";
import { env } from "@/server/config/env";
import { logger } from "@/server/infrastructure/logger/logger";
import { readCaFile } from "./dynsec";
import { signForPublish } from "./command-signing";

const log = logger.child({ module: "mqtt-publisher" });

/**
 * Publish-only MQTT client used by the web process to dispatch commands.
 *
 * It never subscribes, so a duplicate created by dev HMR costs one idle TCP
 * connection and nothing more. Command publishes are keyed by a deterministic
 * command id and are therefore idempotent.
 */
const globalForPublisher = globalThis as unknown as {
  __zenstierPublisher?: MqttClient;
};

function client(): MqttClient {
  if (globalForPublisher.__zenstierPublisher) {
    return globalForPublisher.__zenstierPublisher;
  }

  const ca = readCaFile();
  const created = mqtt.connect(env.MQTT_URL, {
    clientId: `zenstier-web-${process.pid}-${Math.random().toString(16).slice(2, 8)}`,
    username: env.MQTT_BACKEND_USERNAME,
    password: env.MQTT_BACKEND_PASSWORD,
    protocolVersion: 4,
    clean: true,
    reconnectPeriod: 2_000,
    connectTimeout: 10_000,
    ...(ca ? { ca: [ca], rejectUnauthorized: true } : {}),
  });

  created.on("error", (err) =>
    log.error("publisher error", { error: String(err) }),
  );
  created.on("connect", () => log.info("command publisher connected"));

  globalForPublisher.__zenstierPublisher = created;
  return created;
}

/**
 * Publishes to an agent: a command topic (device or broadcast) or a terminal
 * / log-follow input topic. Every message is signed here with the
 * command-signing key, which agents require (command-signing.ts); there is
 * no other way to publish to an agent, so no path can skip it.
 */
export function publishCommand(topic: string, payload: unknown): Promise<void> {
  let body: string;
  try {
    body = JSON.stringify(signForPublish(topic, payload));
  } catch (err) {
    return Promise.reject(err);
  }
  return new Promise((resolve, reject) => {
    client().publish(
      topic,
      body,
      { qos: 1, retain: false },
      (err) => (err ? reject(err) : resolve()),
    );
  });
}

/** Clears a retained status message when a device is deleted. */
export function clearRetainedStatus(topic: string): Promise<void> {
  return new Promise((resolve, reject) => {
    client().publish(topic, "", { qos: 1, retain: true }, (err) =>
      err ? reject(err) : resolve(),
    );
  });
}
