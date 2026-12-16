import "server-only";
import { createHash, randomUUID, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { env } from "@/server/config/env";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  PINS_ID_PREFIX,
  PROTOCOL_VERSION,
  topics,
  type IntegrityReport,
  type PinUpdate,
} from "@/lib/protocol";

/**
 * TLS pins for agents.
 *
 * The configured set (AGENT_TLS_*_PINS plus the pin of each *_CERT_FILE) goes
 * to agents in the enrollment response and, through `update_pins`, on every
 * connect until the agent reports holding it. The agent never enforces a
 * delivered set until a connection presents a key in it, so a wrong value here
 * leaves devices on their previous set instead of cutting them off; see
 * agent/internal/pins for the full rule.
 *
 * The set id is derived from its content, so every process computes the same
 * id and the agent's report can be compared without any stored state.
 */

const log = logger.child({ module: "tls-pins" });

const PIN = /^[A-Za-z0-9+/]{43}=$/;

/** Canonical base64 pin, accepting the "sha256/" and "sha256//" prefixes. */
export function parsePin(text: string): string | null {
  const s = text.trim().replace(/^sha256\/\/?/, "");
  if (!PIN.test(s)) return null;
  const raw = Buffer.from(s, "base64");
  return raw.length === 32 ? raw.toString("base64") : null;
}

/** Pin of a certificate's public key: SHA-256 of the DER SPKI, base64. */
export function spkiPin(cert: X509Certificate): string {
  const der = cert.publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("base64");
}

/** Pin of the first certificate in a PEM file (the leaf of a full chain). */
export function pinFromPemFile(path: string): string {
  const pem = readFileSync(resolve(/* turbopackIgnore: true */ process.cwd(), path), "utf8");
  return spkiPin(new X509Certificate(pem));
}

export function pinSetId(broker: string[], server: string[]): string {
  const digest = createHash("sha256")
    .update(JSON.stringify({ broker, server }))
    .digest("hex");
  return `pins-${digest.slice(0, 16)}`;
}

/** Validated, de-duplicated and sorted. Throws on an invalid pin. */
export function parsePinList(text: string, what: string): string[] {
  const out = new Set<string>();
  for (const part of text.split(",")) {
    if (!part.trim()) continue;
    const pin = parsePin(part);
    if (!pin) throw new Error(`${what}: "${part.trim()}" is not a base64 SHA-256 SPKI pin`);
    out.add(pin);
  }
  return [...out].sort();
}

/** Re-read cert files this often, so a renewed certificate is picked up. */
const CACHE_MS = 5 * 60_000;
let cache: { at: number; value: PinUpdate | null } | null = null;

function computeDesired(): PinUpdate | null {
  const broker = new Set(parsePinList(env.AGENT_TLS_BROKER_PINS, "AGENT_TLS_BROKER_PINS"));
  const server = new Set(parsePinList(env.AGENT_TLS_SERVER_PINS, "AGENT_TLS_SERVER_PINS"));
  if (env.AGENT_TLS_BROKER_CERT_FILE) broker.add(pinFromPemFile(env.AGENT_TLS_BROKER_CERT_FILE));
  if (env.AGENT_TLS_SERVER_CERT_FILE) server.add(pinFromPemFile(env.AGENT_TLS_SERVER_CERT_FILE));
  if (broker.size === 0 && server.size === 0) return null;
  const b = [...broker].sort();
  const s = [...server].sort();
  return { id: pinSetId(b, s), broker: b, server: s };
}

/**
 * The pin set agents should hold, or null when pinning is not configured.
 * A configuration error is logged and treated as "not configured": pushing a
 * half-read set would be worse than pushing none.
 */
export function desiredPins(now = Date.now()): PinUpdate | null {
  if (cache && now - cache.at < CACHE_MS) return cache.value;
  let value: PinUpdate | null = null;
  try {
    value = computeDesired();
  } catch (err) {
    log.error("TLS pin configuration is invalid; not delivering pins", { error: String(err) });
  }
  cache = { at: now, value };
  return value;
}

/** For tests and the verify script. */
export function resetPinCache() {
  cache = null;
}

type PinsReport = NonNullable<IntegrityReport["tls_pins"]>;

/** Whether the agent holds `desired` on both endpoints, enforced or pending. */
export function holdsPinSet(report: PinsReport | undefined, desired: PinUpdate): boolean {
  if (!report) return false;
  const holds = (e: PinsReport["broker"]) =>
    e.id === desired.id || e.pending.some((p) => p.id === desired.id);
  return holds(report.broker) && holds(report.server);
}

/** Per endpoint: enforced, pending, or neither. For the device page. */
export function pinStatus(
  report: PinsReport | undefined,
  desired: PinUpdate | null,
): { broker: "enforced" | "pending" | "missing" | "unpinned"; server: "enforced" | "pending" | "missing" | "unpinned" } {
  const one = (e: PinsReport["broker"] | undefined, want: string[]) => {
    if (!desired) return e && e.pins.length > 0 ? ("enforced" as const) : ("unpinned" as const);
    if (!e) return "missing" as const;
    if (e.id === desired.id) return want.length ? ("enforced" as const) : ("unpinned" as const);
    if (e.pending.some((p) => p.id === desired.id)) return "pending" as const;
    return "missing" as const;
  };
  return {
    broker: one(report?.broker, desired?.broker ?? []),
    server: one(report?.server, desired?.server ?? []),
  };
}

/**
 * Called for every on-connect status from an agent that reports integrity
 * (older agents do not, and would reject the type). Sends the configured set
 * unless the agent already holds it. Idempotent: the agent ignores a set id it
 * has.
 */
export async function pushPinsIfNeeded(
  deviceId: string,
  report: PinsReport | undefined,
): Promise<boolean> {
  const desired = desiredPins();
  if (!desired || holdsPinSet(report, desired)) return false;
  try {
    const { publishCommand } = await import("@/server/infrastructure/mqtt/publisher");
    const issuedAt = new Date();
    await publishCommand(topics.command(deviceId), {
      v: PROTOCOL_VERSION,
      id: `${PINS_ID_PREFIX}${randomUUID()}`,
      type: "update_pins",
      issued_at: issuedAt.toISOString(),
      expires_at: new Date(issuedAt.getTime() + 60_000).toISOString(),
      tls_pins: desired,
    });
    log.info("TLS pin set sent", { deviceId, pinSetId: desired.id });
    return true;
  } catch (err) {
    log.warn("could not send TLS pin set", { deviceId, error: String(err) });
    return false;
  }
}
