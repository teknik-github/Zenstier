/**
 * The Mosquitto dynamic-security admin credential, for the scripts that
 * administer the broker directly (dynsec:seed, dynsec:verify, logs:verify).
 *
 * It lives in .env.broker (mode 0600, written by scripts/bootstrap.sh), which
 * Next.js does not auto-load and the worker never reads: neither process has
 * any use for full broker control. An older checkout that still keeps
 * MQTT_ADMIN_* in .env keeps working, with a warning; rerunning bootstrap
 * moves them.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { parse } from "dotenv";

export const BROKER_ENV_FILE = process.env.ZENSTIER_BROKER_ENV_FILE ?? ".env.broker";

export interface BrokerAdmin {
  username: string;
  password: string;
}

export function brokerAdmin(): BrokerAdmin {
  const path = resolve(process.cwd(), BROKER_ENV_FILE);
  let fromFile: Record<string, string> = {};
  if (existsSync(path)) {
    const mode = statSync(path).mode & 0o777;
    if (mode & 0o077) {
      console.warn(`! ${BROKER_ENV_FILE} is readable by others (${mode.toString(8)}); run: chmod 600 ${BROKER_ENV_FILE}`);
    }
    fromFile = parse(readFileSync(path));
  }

  const username = fromFile.MQTT_ADMIN_USERNAME || process.env.MQTT_ADMIN_USERNAME || "admin";
  const password = fromFile.MQTT_ADMIN_PASSWORD || process.env.MQTT_ADMIN_PASSWORD;
  if (!password) {
    throw new Error(
      `No broker admin credential: MQTT_ADMIN_PASSWORD is not in ${BROKER_ENV_FILE}. Run ./scripts/bootstrap.sh to create it.`,
    );
  }
  if (!fromFile.MQTT_ADMIN_PASSWORD) {
    console.warn(
      `! Using MQTT_ADMIN_* from .env. Move them to ${BROKER_ENV_FILE} (rerun ./scripts/bootstrap.sh), so the dashboard and worker stop loading the broker admin.`,
    );
  }
  return { username, password };
}
