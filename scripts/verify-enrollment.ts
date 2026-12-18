/**
 * Enrollment token claim: one token, one set of credentials.
 *
 * Fires concurrent enrollments at the same token and proves exactly one gets
 * the broker password; the rest are refused with already_used. The password
 * is made at enrollment, so nothing usable is stored while a token waits: no
 * Redis key, no password hash, and the broker accepts exactly the password the
 * winner received. Then the rollback paths: a broker failure after the claim
 * leaves the token ACTIVE so it can be retried, a leftover secret from older
 * versions is never handed out, and a revoke in the middle stays a revoke.
 *
 * Needs Postgres, Redis and the broker (tokens provision real, disabled
 * dynsec clients with unique names; every one is deleted at the end).
 */
import "dotenv/config";
import bcrypt from "bcryptjs";
import mqtt from "mqtt";
import { env } from "../src/server/config/env";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { redis } from "../src/server/infrastructure/events/bus";
import { dynsec, readCaFile } from "../src/server/infrastructure/mqtt/dynsec";
import { hashPassword } from "../src/server/modules/auth/password";
import { createTeam } from "../src/server/modules/teams/team.service";
import {
  consumeEnrollmentToken,
  createEnrollmentToken,
  EnrollmentError,
  revokeToken,
} from "../src/server/modules/tokens/token.service";

let passed = 0;
let failed = 0;
function expect(name: string, condition: boolean, detail = "") {
  if (condition) {
    passed++;
    console.log(`  ✓ ${name}`);
  } else {
    failed++;
    console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

type Settled = PromiseSettledResult<Awaited<ReturnType<typeof consumeEnrollmentToken>>>;
const codeOf = (r: Settled) =>
  r.status === "rejected" ? (r.reason instanceof EnrollmentError ? r.reason.code : String(r.reason)) : "ok";

/** Whether the broker accepts these device credentials (CONNACK 0). */
async function brokerAccepts(username: string, password: string): Promise<boolean> {
  const ca = readCaFile();
  return new Promise((resolve) => {
    const client = mqtt.connect(env.MQTT_URL, {
      clientId: username,
      username,
      password,
      protocolVersion: 4,
      reconnectPeriod: 0,
      connectTimeout: 8_000,
      ...(ca ? { ca: [ca], rejectUnauthorized: true } : {}),
    });
    const done = (ok: boolean) => {
      client.end(true);
      resolve(ok);
    };
    client.once("connect", () => done(true));
    client.once("error", () => done(false));
    client.once("close", () => done(false));
  });
}

async function main() {
  const suffix = Date.now();
  const user = await prisma.user.create({
    data: { email: `enroll-${suffix}@test.local`, name: "Enroll", passwordHash: await hashPassword("not-a-real-password") },
  });
  const team = await createTeam(user.id, `Enroll Test ${suffix}`);
  const tokens: string[] = [];
  const issue = async (name: string) => {
    const t = await createEnrollmentToken(user.id, team.id, `${name}-${suffix}`);
    tokens.push(t.tokenId);
    return t;
  };

  try {
    console.log("\nNothing usable is stored before enrollment");
    {
      const t = await issue("atrest");
      const row = await prisma.authToken.findUniqueOrThrow({ where: { id: t.tokenId } });
      expect("no pending secret in Redis", (await redis().exists(`zenstier:pending:${t.tokenId}`)) === 0);
      expect("no password hash in the database", !row.mqttPasswordHash.startsWith("$2"));
      const result = await consumeEnrollmentToken(t.plaintextToken, { hostname: "atrest" });
      const after = await prisma.authToken.findUniqueOrThrow({ where: { id: t.tokenId } });
      expect("after enrollment the hash matches the password handed out", await bcrypt.compare(result.mqttPassword, after.mqttPasswordHash));
      expect("the broker accepts the password handed out", await brokerAccepts(result.mqttUsername, result.mqttPassword));
      expect("and refuses any other", !(await brokerAccepts(result.mqttUsername, "not-the-password")));
    }

    console.log("\nConcurrent enrollments with one token");
    for (const n of [2, 8]) {
      const t = await issue(`race${n}`);
      const results = await Promise.allSettled(
        Array.from({ length: n }, (_, i) => consumeEnrollmentToken(t.plaintextToken, { hostname: `host-${i}` })),
      );
      const codes = results.map(codeOf);
      const winners = results.filter((r) => r.status === "fulfilled");
      expect(`${n} in parallel: exactly one gets credentials (${codes.join(",")})`, winners.length === 1);
      expect(`${n} in parallel: every other one is already_used`, codes.filter((c) => c === "already_used").length === n - 1);
      const row = await prisma.authToken.findUniqueOrThrow({ where: { id: t.tokenId } });
      expect(`${n} in parallel: the token is CONSUMED once`, row.status === "CONSUMED" && row.consumedAt !== null);
      expect(
        `${n} in parallel: one DEVICE_ENROLLED audit entry`,
        (await prisma.auditLog.count({ where: { teamId: team.id, action: "DEVICE_ENROLLED", targetId: row.deviceId } })) === 1,
      );
      const winner = winners[0]?.status === "fulfilled" ? winners[0].value : null;
      expect(
        `${n} in parallel: the stored hash is the winner's password`,
        !!winner && (await bcrypt.compare(winner.mqttPassword, row.mqttPasswordHash)),
      );
      const again = await consumeEnrollmentToken(t.plaintextToken, {}).then(() => "ok", (e) => (e as EnrollmentError).code);
      expect(`${n} in parallel: a later attempt is refused (${again})`, again === "already_used");
    }

    console.log("\nRollback after the claim");
    {
      // Tokens issued by older versions left the plaintext password here.
      const t = await issue("legacy");
      await redis().set(`zenstier:pending:${t.tokenId}`, "legacy-secret", "EX", 600);
      const result = await consumeEnrollmentToken(t.plaintextToken, {});
      expect("a leftover Redis secret is never handed out", result.mqttPassword !== "legacy-secret");
      expect("and is deleted at enrollment", (await redis().exists(`zenstier:pending:${t.tokenId}`)) === 0);
    }
    {
      const t = await issue("brokerfail");
      // The broker refuses to enable a client that is not there.
      await dynsec.send([{ command: "deleteClient", username: t.deviceId }]);
      const code = await consumeEnrollmentToken(t.plaintextToken, {}).then(() => "ok", (e) => (e instanceof EnrollmentError ? e.code : "error"));
      const row = await prisma.authToken.findUniqueOrThrow({ where: { id: t.tokenId } });
      expect(`a broker failure fails the enrollment (${code})`, code !== "ok");
      expect("and leaves the token ACTIVE for a retry", row.status === "ACTIVE" && row.consumedAt === null);
      expect("with no password hash recorded", !row.mqttPasswordHash.startsWith("$2"));
      expect(
        "and no DEVICE_ENROLLED audit entry",
        (await prisma.auditLog.count({ where: { teamId: team.id, action: "DEVICE_ENROLLED", targetId: row.deviceId } })) === 0,
      );
    }
    {
      const t = await issue("revoked");
      await revokeToken(user.id, team.id, t.tokenId);
      const code = await consumeEnrollmentToken(t.plaintextToken, {}).then(() => "ok", (e) => (e as EnrollmentError).code);
      const row = await prisma.authToken.findUniqueOrThrow({ where: { id: t.tokenId } });
      expect(`a revoked token is refused (${code}) and stays revoked`, code === "revoked" && row.status === "REVOKED");
    }
  } finally {
    for (const id of tokens) {
      const row = await prisma.authToken.findUnique({ where: { id }, select: { status: true } });
      if (row && row.status !== "REVOKED") await revokeToken(user.id, team.id, id).catch(() => undefined);
    }
    await prisma.team.delete({ where: { id: team.id } }).catch(() => undefined);
    await prisma.user.delete({ where: { id: user.id } }).catch(() => undefined);
  }

  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await dynsec.close().catch(() => undefined);
  await prisma.$disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
