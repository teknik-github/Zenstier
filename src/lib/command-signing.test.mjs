// Signed-command wire format, pinned by the same golden vectors as
// agent/internal/cmdsig/golden_test.go. If these drift, every agent refuses
// every command.
//
// Run with: node --experimental-strip-types src/lib/command-signing.test.mjs
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, verify, sign } from "node:crypto";
import {
  certificateText,
  COMMAND_DOMAIN,
  FRAME_DOMAIN,
  keyIdFor,
  nextFrameSeq,
  parseCertificate,
  rawPublicKey,
  seal,
  signedMessage,
  signPublish,
  signTargetFor,
  SIGNED_COMMAND_LIFETIME_MS,
} from "./command-signing.ts";

let failures = 0;
let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
  } catch (err) {
    failures++;
    console.error(`FAIL ${name}\n  ${err.message}`);
  }
}

const fromSeed = (hex) =>
  createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(hex, "hex")]),
    format: "der",
    type: "pkcs8",
  });

const G = {
  signingSeed: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  releaseSeed: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
  signingPub: "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
  releasePub: "Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc=",
  keyId: "csk-56475aa75463474c",
  cert:
    "zenstier-command-key-cert-v1\n" +
    "purpose=command-signing\n" +
    "key_id=csk-56475aa75463474c\n" +
    "public_key=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n" +
    "serial=7\n" +
    "issued_at=2026-12-18T00:00:00Z\n" +
    "not_after=2036-12-18T00:00:00Z\n",
  certSig: "jlXkBVfSfxJOfeJb4GOg6GmX/d90SVX2uLTI8yqWm7vVnMh/24+BvlBCB7CliVqiNiXU6Q24Aq2D8SETIffjBA==",
  vectors: [
    {
      domain: "zenstier-cmd-v1",
      target: "dev-golden",
      payload: `{"v":1,"id":"golden-1","type":"exec","issued_at":"2026-12-18T00:00:00.000Z","expires_at":"2026-12-18T00:05:00.000Z","command":"uptime"}`,
      sig: "gCL/RgwS8TIyGPlECvfENZ9dAfOADQLIH+2WyOB7ATa7OF4/ji4WD/FRAFDQJ+EXzYgcprRHS2wFfifm91BWDA==",
    },
    {
      domain: "zenstier-cmd-v1",
      target: "group:grp-1",
      payload: `{"v":1,"batch_id":"batch-1","type":"exec","issued_at":"2026-12-18T00:00:00.000Z","expires_at":"2026-12-18T00:05:00.000Z","command":"id"}`,
      sig: "lXUZ9QGbp3It5jCSBXXfxNMgIqY0AN8+5vDe/UtyJL3OY84zaA4aYk2Tw0W1DQDmidhwn9bAYvby5bbF6olkBg==",
    },
    {
      domain: "zenstier-frame-v1",
      target: "pty/dev-golden/session-0001",
      payload: `{"t":"i","d":"bHMK","seq":1797552000000000}`,
      sig: "3i/VJaUCA31eZcXRvf9h7R+0qAZTz26gNNUBEneYbMI7oCop92gQhHdWPuV2qyGOD1nEvWbBlEebGDlywB0ECw==",
    },
  ],
};

const signing = fromSeed(G.signingSeed);
const release = fromSeed(G.releaseSeed);

test("golden keys and key id", () => {
  assert.equal(rawPublicKey(signing).toString("base64"), G.signingPub);
  assert.equal(rawPublicKey(release).toString("base64"), G.releasePub);
  assert.equal(keyIdFor(rawPublicKey(signing)), G.keyId);
});

test("golden certificate text and signature", () => {
  const text = certificateText({
    publicKey: rawPublicKey(signing),
    serial: 7,
    issuedAt: new Date("2026-12-18T00:00:00Z"),
    notAfter: new Date("2036-12-18T00:00:00Z"),
  });
  assert.equal(text, G.cert);
  assert.equal(sign(null, Buffer.from(text), release).toString("base64"), G.certSig);
  const parsed = parseCertificate(text);
  assert.equal(parsed.keyId, G.keyId);
  assert.equal(parsed.serial, 7);
});

test("golden signatures (commands, broadcast, frame)", () => {
  for (const v of G.vectors) {
    const env = seal(signing, G.keyId, v.domain, v.target, Buffer.from(v.payload));
    assert.equal(env.sig, v.sig, `${v.target}`);
    assert.equal(Buffer.from(env.payload, "base64").toString(), v.payload);
  }
});

test("topic to signature target", () => {
  assert.deepEqual(signTargetFor("zenstier/dev-1/command"), { domain: COMMAND_DOMAIN, target: "dev-1" });
  assert.deepEqual(signTargetFor("zenstier/broadcast/g1/command"), { domain: COMMAND_DOMAIN, target: "group:g1" });
  assert.deepEqual(signTargetFor("zenstier/dev-1/pty/s1/in"), { domain: FRAME_DOMAIN, target: "pty/dev-1/s1" });
  assert.deepEqual(signTargetFor("zenstier/dev-1/logs/s1/in"), { domain: FRAME_DOMAIN, target: "logs/dev-1/s1" });
  for (const bad of ["zenstier/dev-1/status", "zenstier/dev-1/result", "zenstier/broadcast/command", "zenstier/dev-1/pty/s1/out", "other/dev-1/command"]) {
    assert.equal(signTargetFor(bad), null, bad);
  }
});

test("signPublish signs the exact bytes it sends, capping expiry", () => {
  const now = Date.parse("2026-12-18T00:00:00Z");
  const msg = signPublish(signing, G.keyId, "zenstier/dev-1/command", {
    v: 1, id: "c1", type: "exec", command: "id",
    expires_at: new Date(now + 3_600_000).toISOString(),
  }, now);
  const env = msg.zsig;
  const bytes = Buffer.from(env.payload, "base64");
  const inner = JSON.parse(bytes.toString());
  assert.equal(inner.expires_at, new Date(now + SIGNED_COMMAND_LIFETIME_MS).toISOString());
  assert.equal(msg.expires_at, inner.expires_at, "plain copy matches the signed one");
  assert.equal(env.target, "dev-1");
  const ok = verify(null, signedMessage(COMMAND_DOMAIN, "dev-1", G.keyId, bytes), rawKeyObject(), Buffer.from(env.sig, "base64"));
  assert.ok(ok);
  // A shorter expiry is kept; a missing one gets the cap.
  const short = signPublish(signing, G.keyId, "zenstier/dev-1/command", { v: 1, id: "c2", expires_at: new Date(now + 60_000).toISOString() }, now);
  assert.equal(short.expires_at, new Date(now + 60_000).toISOString());
  const none = signPublish(signing, G.keyId, "zenstier/dev-1/command", { v: 1, id: "c3" }, now);
  assert.equal(none.expires_at, new Date(now + SIGNED_COMMAND_LIFETIME_MS).toISOString());
});

test("signPublish refuses other topics and double signing", () => {
  assert.throws(() => signPublish(signing, G.keyId, "zenstier/dev-1/status", { v: 1 }));
  assert.throws(() => signPublish(signing, G.keyId, "zenstier/dev-1/command", { v: 1, zsig: {} }));
});

test("frames carry a strictly increasing seq", () => {
  const now = Date.parse("2026-12-18T00:00:00Z");
  const a = signPublish(signing, G.keyId, "zenstier/dev-1/pty/session-1/in", { t: "i", d: "aQ==" }, now);
  const b = signPublish(signing, G.keyId, "zenstier/dev-1/pty/session-1/in", { t: "i", d: "aQ==" }, now);
  assert.ok(b.seq > a.seq);
  assert.ok(a.seq >= now * 1000 && a.seq < (now + 1) * 1000 + 1000);
  assert.equal(JSON.parse(Buffer.from(a.zsig.payload, "base64")).seq, a.seq);
  assert.ok(Number.isSafeInteger(nextFrameSeq()));
});

test("certificate parsing is strict", () => {
  const good = G.cert;
  for (const bad of [
    good.replace("purpose=command-signing", "purpose=release"),
    good + "admin=true\n",
    good + "serial=8\n",
    good.replace("key_id=csk-", "key_id=csk-0"),
    good.replace("serial=7", "serial=07"),
    good.slice(0, -1),
  ]) {
    assert.throws(() => parseCertificate(bad));
  }
});

function rawKeyObject() {
  return createPublicKey(signing);
}

if (failures > 0) {
  console.error(`${failures} failed, ${passed} passed`);
  process.exit(1);
}
console.log(`command-signing: ${passed} passed`);
