/**
 * Agent release signing.
 *
 *   pnpm agent:release keygen [--out ~/.zenstier/agent-release.key]
 *   pnpm agent:release sign --key ~/.zenstier/agent-release.key
 *   pnpm agent:release signing-keygen --out infra/keys/command-signing.key
 *   pnpm agent:release cert --key ~/.zenstier/agent-release.key \
 *       --signing-key infra/keys/command-signing.key --serial 1 \
 *       [--days 365 | --not-after 2027-12-31T00:00:00Z] --out infra/keys/command-signing.cert.json
 *
 * keygen writes the private key OUTSIDE the repository (keep it offline; it
 * can push code to every host) and the public key to
 * agent/keys/agent-release.pub, which `make -C agent build` embeds.
 *
 * sign reads every agent/dist/zenstier-linux-<arch> with the .version file
 * the Makefile wrote beside it, and writes zenstier-linux-<arch>.release.json.
 * A binary with no .version, or rebuilt after it, is skipped: signing a stale
 * binary under a new version number would ship old code as an upgrade. The signed
 * bytes must match agent/internal/update.Manifest exactly. It also writes
 * SHA256SUMS for the signed binaries, SHA256SUMS.sig (base64 ed25519 over
 * SHA256SUMS, checked by install.sh) and install.sh with the release public
 * key embedded: publish all of them under /downloads/<version>/.
 *
 * signing-keygen makes the dashboard's command-signing key (PKCS#8 PEM, 0600;
 * COMMAND_SIGNING_KEY_FILE). It is an online key: the dashboard and worker
 * read it. cert certifies it with the OFFLINE release key, so agents built
 * with that key accept it (COMMAND_SIGNING_CERT_FILE). Rotating the signing
 * key: signing-keygen a new one, cert it with a higher --serial, point both
 * variables at the new files; agents switch on their next heartbeat and
 * never go back to a lower serial. The text format must match
 * agent/internal/cmdsig.CertText exactly (src/lib/command-signing.ts).
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { certificateText, keyIdFor, parseCertificate } from "../src/lib/command-signing";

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

  // Checksums of what was just signed, in sha256sum's format, and a detached
  // signature install.sh checks with the release key embedded in it.
  const sums = binaries
    .filter((f) => existsSync(path.join(dist, `${f}.release.json`)))
    .sort()
    .map((f) => `${createHash("sha256").update(readFileSync(path.join(dist, f))).digest("hex")}  ${f}\n`)
    .join("");
  writeFileSync(path.join(dist, "SHA256SUMS"), sums);
  const sumsSig = sign(null, Buffer.from(sums), privateKey);
  writeFileSync(path.join(dist, "SHA256SUMS.sig"), sumsSig.toString("base64") + "\n");
  const installer = readFileSync(path.join(root, "agent/packaging/install.sh"), "utf8");
  if (!installer.includes("@@RELEASE_PUBKEY_PEM@@")) throw new Error("install.sh has no release key placeholder");
  const pem = (publicKey.export({ format: "pem", type: "spki" }) as string).trim();
  writeFileSync(path.join(dist, "install.sh"), installer.replace("@@RELEASE_PUBKEY_PEM@@", pem), { mode: 0o755 });
  console.log("wrote SHA256SUMS, SHA256SUMS.sig and install.sh (release key embedded)");
}

function signingKeygen() {
  const outArg = arg("--out");
  if (!outArg) throw new Error("--out <path> is required (e.g. infra/keys/command-signing.key)");
  const out = expand(outArg);
  if (existsSync(out)) throw new Error(`${out} exists; refusing to overwrite a signing key`);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  mkdirSync(path.dirname(out), { recursive: true, mode: 0o700 });
  writeFileSync(out, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600, flag: "wx" });
  console.log(`command-signing key: ${out} (0600; COMMAND_SIGNING_KEY_FILE)`);
  console.log(`key id:              ${keyIdFor(Buffer.from(rawPublicKey(publicKey), "base64"))}`);
}

function certify() {
  const keyPath = arg("--key");
  const signingPath = arg("--signing-key");
  const outArg = arg("--out");
  const serial = Number(arg("--serial"));
  if (!keyPath || !signingPath || !outArg) {
    throw new Error("--key <release key>, --signing-key <command-signing key> and --out <path> are required");
  }
  if (!Number.isSafeInteger(serial) || serial < 1) throw new Error("--serial <n> (a positive integer, higher than the last) is required");
  const releaseKey = createPrivateKey(readFileSync(expand(keyPath)));
  const releasePub = rawPublicKey(createPublicKey(releaseKey));
  if (existsSync(pubPath) && readFileSync(pubPath, "utf8").trim() !== releasePub) {
    throw new Error(`release key does not match ${pubPath}; agents built from it would refuse this certificate`);
  }
  const signingKey = createPrivateKey(readFileSync(expand(signingPath)));
  if (signingKey.asymmetricKeyType !== "ed25519") throw new Error("--signing-key is not an ed25519 key");
  const signingPub = Buffer.from(rawPublicKey(createPublicKey(signingKey)), "base64");
  let notAfter: Date | null = null;
  if (arg("--not-after")) notAfter = new Date(arg("--not-after")!);
  else if (arg("--days")) notAfter = new Date(Date.now() + Number(arg("--days")) * 86_400_000);
  if (notAfter && !Number.isFinite(notAfter.getTime())) throw new Error("bad --not-after / --days");

  const out = expand(outArg);
  if (existsSync(out)) {
    try {
      const prev = parseCertificate(JSON.parse(readFileSync(out, "utf8")).cert);
      if (serial <= prev.serial && prev.keyId !== keyIdFor(signingPub)) {
        throw new Error(`${out} holds serial ${prev.serial} for ${prev.keyId}; a new key needs a higher --serial`);
      }
    } catch (err) {
      if ((err as Error).message.includes("higher --serial")) throw err;
    }
  }
  const text = certificateText({ publicKey: signingPub, serial, issuedAt: new Date(), notAfter });
  const signature = sign(null, Buffer.from(text), releaseKey);
  if (!verify(null, Buffer.from(text), createPublicKey(releaseKey), signature)) throw new Error("self-check failed");
  mkdirSync(path.dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify({ cert: text, signature: signature.toString("base64") }, null, 2) + "\n");
  const parsed = parseCertificate(text);
  console.log(`certificate: ${out} (COMMAND_SIGNING_CERT_FILE)`);
  console.log(`key id ${parsed.keyId}, serial ${parsed.serial}${notAfter ? `, not after ${notAfter.toISOString()}` : ", no expiry"}`);
}

const cmd = process.argv[2];
try {
  if (cmd === "keygen") keygen();
  else if (cmd === "sign") signReleases();
  else if (cmd === "signing-keygen") signingKeygen();
  else if (cmd === "cert") certify();
  else {
    console.error(
      "usage: agent-release keygen [--out PATH] | sign --key PATH | signing-keygen --out PATH |\n" +
        "       cert --key RELEASE_KEY --signing-key PATH --serial N [--days N | --not-after DATE] --out PATH",
    );
    process.exit(2);
  }
} catch (err) {
  console.error(`error: ${(err as Error).message}`);
  process.exit(1);
}
