/**
 * Signed commands: the wire format shared with agent/internal/cmdsig.
 *
 * The agent executes nothing the dashboard's command-signing key did not
 * sign. A signature covers the exact payload bytes, so nothing is
 * canonicalised:
 *
 *   domain "\n" target "\n" kid "\n" payload
 *
 * - domain is "zenstier-cmd-v1" for a command topic and "zenstier-frame-v1"
 *   for a terminal or log-follow input frame;
 * - target is the device id, "group:<id>" for a broadcast, or
 *   "pty/<device>/<session>" / "logs/<device>/<session>" for a frame; the
 *   agent computes it from the topic the message arrived on;
 * - kid names the key ("csk-" + 16 hex digits of SHA-256 of the raw key).
 *
 * The published message is the plain payload with a `zsig` member added:
 *
 *   { ...payload, "zsig": { kid, target, payload: base64(bytes), sig } }
 *
 * An agent that verifies reads only `zsig.payload`; the plain members are
 * for agents that predate signing, which ignore `zsig`. Golden vectors in
 * command-signing.test.mjs and agent/internal/cmdsig/golden_test.go pin the
 * format on both sides.
 *
 * The key reaches agents in a certificate the operator's offline release key
 * signs (`pnpm agent:release cert`); see certificateText().
 */
import { createHash, createPublicKey, sign, type KeyObject } from "node:crypto";

export const COMMAND_DOMAIN = "zenstier-cmd-v1";
export const FRAME_DOMAIN = "zenstier-frame-v1";
export const CERT_HEADER = "zenstier-command-key-cert-v1";
export const CERT_PURPOSE = "command-signing";

/** System command with no history row: delivers the certificate. */
export const COMMAND_KEY_ID_PREFIX = "ckey-";

/**
 * Signed commands are valid this long. The agent accepts up to 10 minutes
 * ahead of its clock (cmdsig.MaxCommandLifetime), which leaves the rest for
 * clock skew.
 */
export const SIGNED_COMMAND_LIFETIME_MS = 5 * 60_000;

export type Envelope = { kid: string; target: string; payload: string; sig: string };

export type SignTarget =
  | { domain: typeof COMMAND_DOMAIN; target: string }
  | { domain: typeof FRAME_DOMAIN; target: string };

/** The bytes that are signed. */
export function signedMessage(domain: string, target: string, kid: string, payload: Buffer): Buffer {
  for (const part of [domain, target, kid]) {
    if (part.includes("\n")) throw new Error("signed message parts must not contain a newline");
  }
  return Buffer.concat([Buffer.from(`${domain}\n${target}\n${kid}\n`, "utf8"), payload]);
}

/** Raw 32-byte ed25519 public key of a KeyObject (private or public). */
export function rawPublicKey(key: KeyObject): Buffer {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  const der = pub.export({ format: "der", type: "spki" });
  return Buffer.from(der.subarray(der.length - 32));
}

export function keyIdFor(rawPub: Buffer): string {
  return `csk-${createHash("sha256").update(rawPub).digest("hex").slice(0, 16)}`;
}

/**
 * Which signature a topic needs, or null for a topic the server must never
 * publish a command to.
 */
export function signTargetFor(topic: string): SignTarget | null {
  const p = topic.split("/");
  if (p[0] !== "zenstier") return null;
  if (p.length === 3 && p[2] === "command" && p[1] && p[1] !== "broadcast") {
    return { domain: COMMAND_DOMAIN, target: p[1] };
  }
  if (p.length === 4 && p[1] === "broadcast" && p[3] === "command" && p[2]) {
    return { domain: COMMAND_DOMAIN, target: `group:${p[2]}` };
  }
  if (p.length === 5 && (p[2] === "pty" || p[2] === "logs") && p[4] === "in" && p[1] && p[3]) {
    return { domain: FRAME_DOMAIN, target: `${p[2]}/${p[1]}/${p[3]}` };
  }
  return null;
}

export function seal(privateKey: KeyObject, kid: string, domain: string, target: string, payload: Buffer): Envelope {
  const sig = sign(null, signedMessage(domain, target, kid, payload), privateKey);
  return { kid, target, payload: payload.toString("base64"), sig: sig.toString("base64") };
}

/**
 * Frame sequence numbers: this process's clock in microseconds, strictly
 * increasing. The agent accepts unseen values up to 10 s below the highest it
 * has seen (a replay window), so frames from two requests in flight, or from
 * the web and worker processes, may interleave.
 */
let lastSeq = 0;
export function nextFrameSeq(now = Date.now()): number {
  const candidate = now * 1000 + Math.floor(Math.random() * 1000);
  lastSeq = Math.max(lastSeq + 1, candidate);
  return lastSeq;
}

/**
 * Builds the message to publish: the payload's exact JSON is signed, then
 * sent both inside `zsig` and as plain members. Commands get a short
 * `expires_at` (capped here, so no caller can sign a long-lived one); frames
 * get a `seq`.
 */
export function signPublish(
  privateKey: KeyObject,
  kid: string,
  topic: string,
  payload: Record<string, unknown>,
  now = Date.now(),
): Record<string, unknown> {
  const t = signTargetFor(topic);
  if (!t) throw new Error(`refusing to publish to ${topic}: not a command or input topic`);
  if ("zsig" in payload) throw new Error("payload already carries a signature");
  let body: Record<string, unknown>;
  if (t.domain === COMMAND_DOMAIN) {
    const cap = now + SIGNED_COMMAND_LIFETIME_MS;
    const given = typeof payload.expires_at === "string" ? Date.parse(payload.expires_at) : NaN;
    const expires = Number.isFinite(given) ? Math.min(given, cap) : cap;
    body = { ...payload, expires_at: new Date(expires).toISOString() };
  } else {
    body = { ...payload, seq: nextFrameSeq(now) };
  }
  const bytes = Buffer.from(JSON.stringify(body), "utf8");
  return { ...body, zsig: seal(privateKey, kid, t.domain, t.target, bytes) };
}

// ── Certificates ────────────────────────────────────────────────────────────

export type CommandKeyCert = { cert: string; signature: string };

export type ParsedCert = {
  keyId: string;
  publicKey: Buffer;
  serial: number;
  issuedAt: string;
  notAfter: string | null;
};

/** The exact certificate text the release key signs (cmdsig.CertText). */
export function certificateText(opts: {
  publicKey: Buffer;
  serial: number;
  issuedAt: Date;
  notAfter?: Date | null;
}): string {
  if (!Number.isSafeInteger(opts.serial) || opts.serial < 1) throw new Error("serial must be a positive integer");
  const rfc3339 = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
  const lines = [
    CERT_HEADER,
    `purpose=${CERT_PURPOSE}`,
    `key_id=${keyIdFor(opts.publicKey)}`,
    `public_key=${opts.publicKey.toString("base64")}`,
    `serial=${opts.serial}`,
    `issued_at=${rfc3339(opts.issuedAt)}`,
  ];
  if (opts.notAfter) lines.push(`not_after=${rfc3339(opts.notAfter)}`);
  return lines.join("\n") + "\n";
}

/** Parses certificate text (no signature check), as strictly as the agent. */
export function parseCertificate(text: string): ParsedCert {
  if (!text.endsWith("\n")) throw new Error("certificate must end with a newline");
  const lines = text.slice(0, -1).split("\n");
  if (lines[0] !== CERT_HEADER) throw new Error(`not a ${CERT_HEADER} certificate`);
  const fields = new Map<string, string>();
  for (const line of lines.slice(1)) {
    const i = line.indexOf("=");
    if (i <= 0) throw new Error(`malformed certificate line "${line}"`);
    const k = line.slice(0, i);
    if (!["purpose", "key_id", "public_key", "serial", "issued_at", "not_after"].includes(k)) {
      throw new Error(`unknown certificate field "${k}"`);
    }
    if (fields.has(k)) throw new Error(`duplicate certificate field "${k}"`);
    fields.set(k, line.slice(i + 1));
  }
  if (fields.get("purpose") !== CERT_PURPOSE) throw new Error("certificate purpose is not command-signing");
  const publicKey = Buffer.from(fields.get("public_key") ?? "", "base64");
  if (publicKey.length !== 32) throw new Error("certificate public_key is not an ed25519 key");
  if (fields.get("key_id") !== keyIdFor(publicKey)) throw new Error("certificate key_id does not match its key");
  const serial = Number(fields.get("serial"));
  if (!Number.isSafeInteger(serial) || serial < 1 || String(serial) !== fields.get("serial")) {
    throw new Error("certificate serial must be a positive integer");
  }
  return {
    keyId: fields.get("key_id")!,
    publicKey,
    serial,
    issuedAt: fields.get("issued_at") ?? "",
    notAfter: fields.get("not_after") ?? null,
  };
}
