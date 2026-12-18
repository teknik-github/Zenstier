/**
 * Enrollment token claim: one token, one set of credentials.
 *
 * Fires concurrent enrollments at the same token and proves exactly one gets
 * the broker password; the rest are refused with already_used. Then the
 * rollback paths: a missing secret and a broker failure after the claim both
 * leave the token ACTIVE (and, for the broker case, the secret back in Redis)
 * so it can be retried, and a revoke in the middle stays a revoke.
 *
 * Needs Postgres, Redis and the broker (tokens provision real, disabled
 * dynsec clients with unique names; every one is deleted at the end).
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { redis } from "../src/server/infrastructure/events/bus";
import { dynsec } from "../src/server/infrastructure/mqtt/dynsec";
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
      expect(`${n} in parallel: the secret is gone from Redis`, (await redis().exists(`zenstier:pending:${t.tokenId}`)) === 0);
      const again = await consumeEnrollmentToken(t.plaintextToken, {}).then(() => "ok", (e) => (e as EnrollmentError).code);
      expect(`${n} in parallel: a later attempt is refused (${again})`, again === "already_used");
    }

    console.log("\nRollback after the claim");
    {
      const t = await issue("nosecret");
      await redis().del(`zenstier:pending:${t.tokenId}`);
      const code = await consumeEnrollmentToken(t.plaintextToken, {}).then(() => "ok", (e) => (e as EnrollmentError).code);
      const row = await prisma.authToken.findUniqueOrThrow({ where: { id: t.tokenId } });
      expect(`a missing secret is refused (${code}) and the claim is released`, code === "secret_unavailable" && row.status === "ACTIVE" && row.consumedAt === null);
    }
    {
      const t = await issue("brokerfail");
      // The broker refuses to enable a client that is not there.
      await dynsec.send([{ command: "deleteClient", username: t.deviceId }]);
      const code = await consumeEnrollmentToken(t.plaintextToken, {}).then(() => "ok", (e) => (e instanceof EnrollmentError ? e.code : "error"));
      const row = await prisma.authToken.findUniqueOrThrow({ where: { id: t.tokenId } });
      expect(`a broker failure fails the enrollment (${code})`, code !== "ok");
      expect("and leaves the token ACTIVE for a retry", row.status === "ACTIVE" && row.consumedAt === null);
      expect("with the secret back in Redis", (await redis().exists(`zenstier:pending:${t.tokenId}`)) === 1);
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
