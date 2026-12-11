import "server-only";
import { createHash, randomBytes } from "node:crypto";
import { createWriteStream } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import path from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { env } from "@/server/config/env";

/** Absolute storage root. Created on first use, readable by the server only. */
export function storageRoot(): string {
  return path.resolve(env.FILE_STORAGE_DIR);
}

export function maxTransferBytes(): number {
  return env.FILE_TRANSFER_MAX_MB * 1024 * 1024;
}

/**
 * Storage keys are random and never derived from user input, so a file name
 * chosen by a user or a path reported by a device cannot escape the root.
 */
export function newStorageKey(): string {
  return randomBytes(18).toString("hex");
}

export function storagePath(key: string): string {
  if (!/^[0-9a-f]{36}$/.test(key)) throw new Error("invalid storage key");
  return path.join(storageRoot(), key);
}

export class TooLargeError extends Error {
  constructor(readonly limit: number) {
    super(`File exceeds the ${Math.round(limit / 1024 / 1024)} MB limit`);
    this.name = "TooLargeError";
  }
}

export interface StoredFile {
  key: string;
  size: number;
  sha256: string;
}

/**
 * Streams a body to a new storage file, hashing as it goes and aborting past
 * `limit`. Nothing is buffered in memory, and a failed write leaves no file.
 */
export async function storeStream(
  body: ReadableStream<Uint8Array> | Readable,
  limit: number,
): Promise<StoredFile> {
  await mkdir(storageRoot(), { recursive: true, mode: 0o700 });
  const key = newStorageKey();
  const file = storagePath(key);
  const hash = createHash("sha256");
  let size = 0;

  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      size += chunk.length;
      if (size > limit) return cb(new TooLargeError(limit));
      hash.update(chunk);
      cb(null, chunk);
    },
  });

  const source =
    body instanceof Readable
      ? body
      : Readable.fromWeb(body as import("node:stream/web").ReadableStream<Uint8Array>);
  try {
    await pipeline(source, meter, createWriteStream(file, { mode: 0o600, flags: "wx" }));
  } catch (err) {
    await rm(file, { force: true });
    throw err;
  }
  return { key, size, sha256: hash.digest("hex") };
}

export async function removeStored(key: string | null | undefined): Promise<void> {
  if (!key) return;
  await rm(storagePath(key), { force: true });
}
