import "server-only";
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { env } from "@/server/config/env";

/**
 * Encryption at rest for credentials Zenstier must use later in clear (a
 * Telegram bot token), as opposed to ones it only verifies (passwords, API
 * tokens), which are hashed instead.
 *
 * AES-256-GCM with a key derived from AUTH_SECRET by HKDF, separated by
 * purpose so one derived key never serves two uses. A database dump alone no
 * longer yields the credential; database plus .env still does, which is the
 * honest limit of encrypting with a key the same host holds. Rotating
 * AUTH_SECRET makes sealed values unreadable: re-enter them afterwards.
 *
 * Format: "v1:" + base64url(iv[12] | tag[16] | ciphertext). The purpose is
 * also bound as associated data, so a value sealed for one purpose cannot be
 * opened as another.
 */

const VERSION = "v1";

export function deriveKey(purpose: string): Buffer {
  return Buffer.from(hkdfSync("sha256", env.AUTH_SECRET, "zenstier-secret-box", purpose, 32));
}

export function seal(plaintext: string, purpose: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", deriveKey(purpose), iv);
  cipher.setAAD(Buffer.from(purpose));
  const body = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return `${VERSION}:${Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64url")}`;
}

/** Throws when the value was tampered with or sealed under another key. */
export function open(sealed: string, purpose: string): string {
  const [version, payload] = sealed.split(":", 2);
  if (version !== VERSION || !payload) throw new Error("Unrecognised sealed value");
  const raw = Buffer.from(payload, "base64url");
  if (raw.length < 29) throw new Error("Sealed value is truncated");
  const decipher = createDecipheriv("aes-256-gcm", deriveKey(purpose), raw.subarray(0, 12));
  decipher.setAAD(Buffer.from(purpose));
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString("utf8");
}
