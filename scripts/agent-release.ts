/**
 * Agent release signing.
 *
 *   pnpm agent:release keygen [--out ~/.zenstier/agent-release.key]
 *   pnpm agent:release sign --key ~/.zenstier/agent-release.key
 *
 * keygen writes the private key OUTSIDE the repository (keep it offline; it
 * can push code to every host) and the public key to
 * agent/keys/agent-release.pub, which `make -C agent build` embeds.
 *
 * sign reads every agent/dist/zenstier-linux-<arch> with the .version file
 * the Makefile wrote beside it, and writes zenstier-linux-<arch>.release.json.
 * A binary with no .version, or rebuilt after it, is skipped: signing a stale
 * binary under a new version number would ship old code as an upgrade. The signed
 * bytes must match agent/internal/update.Manifest exactly.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const dist = path.join(root, "agent/dist");
const pubPath = path.join(root, "agent/keys/agent-release.pub");

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

function expand(p: string) {
  return p.startsWith("~/") ? path.join(homedir(), p.slice(2)) : path.resolve(p);
}

export function manifest(version: string, arch: string, sha256: string): Buffer {
  return Buffer.from(
    `zenstier-agent-release\nversion=${version}\narch=${arch}\nsha256=${sha256.toLowerCase()}\n`,
  );
}

/** Raw 32-byte ed25519 public key, base64: the form the agent embeds. */
function rawPublicKey(key: ReturnType<typeof createPublicKey>): string {
  const der = key.export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32).toString("base64");
}

function keygen() {
  const out = expand(arg("--out") ?? "~/.zenstier/agent-release.key");
  if (existsSync(out)) throw new Error(`${out} exists; refusing to overwrite a signing key`);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  mkdirSync(path.dirname(out), { recursive: true, mode: 0o700 });
  writeFileSync(out, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600, flag: "wx" });
  mkdirSync(path.dirname(pubPath), { recursive: true });
  writeFileSync(pubPath, rawPublicKey(publicKey) + "\n");
  console.log(`private key: ${out}  (keep offline; back it up)`);
  console.log(`public key:  ${pubPath}  (commit it; rebuild agents to embed it)`);
}

function signReleases() {
  const keyPath = arg("--key");
  if (!keyPath) throw new Error("--key <private key path> is required");
  const privateKey = createPrivateKey(readFileSync(expand(keyPath)));
  const publicKey = createPublicKey(privateKey);
  const pub = rawPublicKey(publicKey);

  if (existsSync(pubPath) && readFileSync(pubPath, "utf8").trim() !== pub) {
    throw new Error(`key does not match ${pubPath}; agents built from it would reject these signatures`);
  }
  const binaries = readdirSync(dist).filter((f) => /^zenstier-linux-[a-z0-9]+$/.test(f));
  if (binaries.length === 0) throw new Error("no binaries in agent/dist; run pnpm agent:build first");
  let signed = 0;
  for (const file of binaries) {
    const arch = file.slice("zenstier-linux-".length);
    const versionFile = path.join(dist, `${file}.version`);
    if (!existsSync(versionFile) || statSync(versionFile).mtimeMs < statSync(path.join(dist, file)).mtimeMs) {
      console.warn(`skipped ${file}: no matching .version from make (rebuild it)`);
      continue;
    }
    const version = readFileSync(versionFile, "utf8").trim();
    if (!/^v?\d+\.\d+\.\d+([-+].*)?$/.test(version)) throw new Error(`bad version for ${file}: ${version}`);
    const body = readFileSync(path.join(dist, file));
    const sha256 = createHash("sha256").update(body).digest("hex");
    const signature = sign(null, manifest(version, arch, sha256), privateKey);
    if (!verify(null, manifest(version, arch, sha256), publicKey, signature)) throw new Error("self-check failed");
    const release = { version, arch, sha256, size: body.length, signature: signature.toString("base64") };
    writeFileSync(path.join(dist, `${file}.release.json`), JSON.stringify(release, null, 2) + "\n");
    console.log(`signed ${file}  ${version}  ${sha256}`);
    signed++;
  }
  if (signed === 0) throw new Error("nothing signed");
}

const cmd = process.argv[2];
try {
  if (cmd === "keygen") keygen();
  else if (cmd === "sign") signReleases();
  else {
    console.error("usage: agent-release keygen [--out PATH] | sign --key PATH");
    process.exit(2);
  }
} catch (err) {
  console.error(`error: ${(err as Error).message}`);
  process.exit(1);
}
