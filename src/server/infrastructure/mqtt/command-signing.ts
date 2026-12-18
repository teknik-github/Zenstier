import "server-only";
import { createPrivateKey, createPublicKey, verify, type KeyObject } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { env } from "@/server/config/env";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  keyIdFor,
  parseCertificate,
  rawPublicKey,
  signPublish,
  type CommandKeyCert,
  type ParsedCert,
} from "@/lib/command-signing";

/**
 * The dashboard's command-signing key, loaded by every process that publishes
 * to agents (Next and the worker). Every publish goes through signForPublish
 * (via publisher.ts), so no command path can skip it.
 *
 * The key file is separate from the broker credentials in .env: a leaked
 * .env or broker password alone no longer reaches a shell on any host. A
 * process that holds the key can still sign anything, so a separate signer
 * process (or an HSM) that only signs what the approval flow released would
 * be stronger; that is future work.
 */

const log = logger.child({ module: "command-signing" });

export type CommandSigner = {
  privateKey: KeyObject;
  keyId: string;
  cert: CommandKeyCert;
  parsed: ParsedCert;
};

/** Re-read the files this often, so a rotated key is picked up. */
const CACHE_MS = 5 * 60_000;
let cache: { at: number; signer: CommandSigner | null; error: Error | null } | null = null;
let warnedUnsigned = false;

function path(p: string) {
  return resolve(/* turbopackIgnore: true */ process.cwd(), p);
}

/** The release public key agents are built with, when it is in the tree. */
function releasePublicKey(): KeyObject | null {
  const file = path(env.AGENT_RELEASE_PUBLIC_KEY_FILE || "agent/keys/agent-release.pub");
  if (!existsSync(file)) return null;
  const raw = Buffer.from(readFileSync(file, "utf8").trim(), "base64");
  if (raw.length !== 32) return null;
  return createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]),
    format: "der",
    type: "spki",
  });
}

function load(): CommandSigner | null {
  const keyFile = env.COMMAND_SIGNING_KEY_FILE || "";
  const certFile = env.COMMAND_SIGNING_CERT_FILE || "";
  if (!keyFile && !certFile) return null;
  if (!keyFile || !certFile) {
    throw new Error("set both COMMAND_SIGNING_KEY_FILE and COMMAND_SIGNING_CERT_FILE, or neither");
  }
  const mode = statSync(path(keyFile)).mode & 0o777;
  if (mode & 0o077) {
    throw new Error(`${keyFile} is group/world accessible (${mode.toString(8)}); run chmod 600 ${keyFile}`);
  }
  const privateKey = createPrivateKey(readFileSync(path(keyFile)));
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error(`${keyFile} is not an ed25519 key`);

  const cert = JSON.parse(readFileSync(path(certFile), "utf8")) as CommandKeyCert;
  if (typeof cert?.cert !== "string" || typeof cert?.signature !== "string") {
    throw new Error(`${certFile} is not a command-signing certificate (expected {"cert","signature"})`);
  }
  const parsed = parseCertificate(cert.cert);
  const pub = rawPublicKey(privateKey);
  if (!parsed.publicKey.equals(pub)) {
    throw new Error(`${certFile} certifies ${parsed.keyId}, but ${keyFile} is ${keyIdFor(pub)}`);
  }
  if (parsed.notAfter && Date.parse(parsed.notAfter) < Date.now()) {
    throw new Error(`${certFile} expired at ${parsed.notAfter}; issue a new one with pnpm agent:release cert`);
  }
  const release = releasePublicKey();
  if (release && !verify(null, Buffer.from(cert.cert), release, Buffer.from(cert.signature, "base64"))) {
    throw new Error(`${certFile} is not signed by the release key (${env.AGENT_RELEASE_PUBLIC_KEY_FILE || "agent/keys/agent-release.pub"}); agents built with it would refuse it`);
  }
  return { privateKey, keyId: parsed.keyId, cert, parsed };
}

/**
 * The signer, or null when signing is not configured. Throws when it is
 * configured but unusable: publishing unsigned then would only make every
 * agent that holds a key refuse the command, and hide why.
 */
export function commandSigner(now = Date.now()): CommandSigner | null {
  if (!cache || now - cache.at >= CACHE_MS) {
    try {
      cache = { at: now, signer: load(), error: null };
    } catch (err) {
      cache = { at: now, signer: null, error: err as Error };
      log.error("command signing is misconfigured", { error: String(err) });
    }
  }
  if (cache.error) throw cache.error;
  return cache.signer;
}

/** For tests and the verify script. */
export function resetCommandSignerCache() {
  cache = null;
  warnedUnsigned = false;
}

/** The certificate agents should hold, or null (not configured or broken). */
export function commandKeyCertificate(): { cert: CommandKeyCert; keyId: string; serial: number } | null {
  try {
    const s = commandSigner();
    return s ? { cert: s.cert, keyId: s.keyId, serial: s.parsed.serial } : null;
  } catch {
    return null;
  }
}

/**
 * The message to publish on `topic`: signed when a key is configured, the
 * plain payload otherwise (accepted only by agents that predate signing).
 */
export function signForPublish(topic: string, payload: unknown): unknown {
  const signer = commandSigner();
  if (!signer) {
    if (!warnedUnsigned) {
      warnedUnsigned = true;
      log.warn("COMMAND_SIGNING_KEY_FILE is not set: commands go out unsigned and every current agent refuses them");
    }
    return payload;
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("only JSON objects can be signed");
  }
  return signPublish(signer.privateKey, signer.keyId, topic, payload as Record<string, unknown>);
}
