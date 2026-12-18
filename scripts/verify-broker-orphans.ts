/**
 * Device deletion never leaves a working broker credential behind.
 *
 *  - A delete whose broker call fails is refused: the device, its token and
 *    its credential all stay, so the operator can retry.
 *  - A successful delete removes the credential first, then the row, and
 *    audits DEVICE_DELETED.
 *  - A credential orphaned anyway (row deleted behind the service's back) is
 *    reported by the reconcile listing and removed by the worker's sweep on
 *    its second consecutive sighting, not the first.
 *
 * The broker is shared with whatever else uses it, so the sweep here only
 * ever sees this run's own credentials (its finder is filtered); the real
 * finder is exercised read-only. Needs Postgres, Redis and the broker.
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { dynsec } from "../src/server/infrastructure/mqtt/dynsec";
import { hashPassword } from "../src/server/modules/auth/password";
import {
  deleteBrokerCredential,
  findOrphanDeviceCredentials,
  sweepOrphanCredentials,
} from "../src/server/modules/devices/broker-orphans";
import { deleteDevice, DeviceRemovalError } from "../src/server/modules/devices/device-removal.service";
import { createTeam } from "../src/server/modules/teams/team.service";
import { createEnrollmentToken, revokeToken } from "../src/server/modules/tokens/token.service";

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

async function brokerHas(username: string): Promise<boolean> {
  const [res] = await dynsec.send([{ command: "getClient", username }]);
  return !res?.error;
}

async function main() {
  const suffix = Date.now();
  const user = await prisma.user.create({
    data: { email: `orphans-${suffix}@test.local`, name: "Orphans", passwordHash: await hashPassword("not-a-real-password") },
  });
  const team = await createTeam(user.id, `Orphans Test ${suffix}`);
  const mine = new Set<string>();
  const issue = async (name: string) => {
    const t = await createEnrollmentToken(user.id, team.id, `${name}-${suffix}`);
    mine.add(t.deviceId);
    return t;
  };

  try {
    console.log("\nDelete with the broker refusing");
    {
      const t = await issue("refused");
      const err = await deleteDevice(user.id, team.id, t.deviceId, {
        deleteCredential: async () => {
          throw new Error("broker unreachable (simulated)");
        },
      }).then(() => null, (e: unknown) => e);
      expect("the delete is refused with a reason", err instanceof DeviceRemovalError && /not deleted/.test(err.message), String(err));
      expect("the device is still there", (await prisma.device.count({ where: { deviceId: t.deviceId } })) === 1);
      const token = await prisma.authToken.findUniqueOrThrow({ where: { id: t.tokenId } });
      expect("its token is still active", token.status === "ACTIVE");
      expect("its credential is still on the broker (revocable later)", await brokerHas(t.deviceId));

      await deleteDevice(user.id, team.id, t.deviceId);
      expect("a retry with the broker back deletes the device", (await prisma.device.count({ where: { deviceId: t.deviceId } })) === 0);
      expect("and the credential", !(await brokerHas(t.deviceId)));
      expect(
        "and audits DEVICE_DELETED",
        (await prisma.auditLog.count({ where: { teamId: team.id, action: "DEVICE_DELETED", metadata: { path: ["deviceId"], equals: t.deviceId } } })) === 1,
      );
    }

    console.log("\nDeleting a device whose token was already revoked");
    {
      const t = await issue("revoked");
      await revokeToken(user.id, team.id, t.tokenId);
      // Simulate a revoke whose broker call was lost: the credential is back.
      await dynsec.send([{ command: "createClient", username: t.deviceId, password: "x".repeat(32), clientid: t.deviceId }]);
      await deleteDevice(user.id, team.id, t.deviceId);
      expect("the leftover credential is deleted too", !(await brokerHas(t.deviceId)));
    }

    console.log("\nOrphan sweep");
    {
      const t = await issue("orphan");
      // Behind the service's back: the row goes, the credential stays.
      await prisma.device.delete({ where: { deviceId: t.deviceId } });
      const found = await findOrphanDeviceCredentials();
      expect("the reconcile listing reports the orphan", found.orphans.includes(t.deviceId));

      // Only this run's credentials, with this run's database counts: the
      // shared broker's other credentials are never touched.
      const find = async () => {
        const all = await findOrphanDeviceCredentials();
        const own = all.orphans.filter((o) => mine.has(o));
        const known = await prisma.authToken.count({ where: { teamId: team.id, status: { not: "REVOKED" } } });
        return { orphans: own, brokerDeviceClients: own.length + known, knownCredentials: known };
      };
      // Keep one live token so the "database knows nothing" guard is not hit.
      await issue("keeper");
      const removed: string[] = [];
      const remove = async (u: string) => {
        removed.push(u);
        await deleteBrokerCredential(u);
      };
      await sweepOrphanCredentials({ find, remove });
      expect("the first sighting removes nothing", removed.length === 0 && (await brokerHas(t.deviceId)));
      await sweepOrphanCredentials({ find, remove });
      expect("the second consecutive sighting removes it", removed.includes(t.deviceId) && !(await brokerHas(t.deviceId)));
      await sweepOrphanCredentials({ find, remove });
      expect("a third sweep has nothing left to do", removed.length === 1);
    }

    console.log("\nThe guard against a wrong database");
    {
      const t = await issue("guard");
      await prisma.device.delete({ where: { deviceId: t.deviceId } });
      const removed: string[] = [];
      const find = async () => ({ orphans: [t.deviceId], brokerDeviceClients: 1, knownCredentials: 0 });
      await sweepOrphanCredentials({ find, remove: async (u) => void removed.push(u) });
      await sweepOrphanCredentials({ find, remove: async (u) => void removed.push(u) });
      expect("nothing is removed when the database knows no credentials", removed.length === 0 && (await brokerHas(t.deviceId)));
      await deleteBrokerCredential(t.deviceId);
    }
  } finally {
    for (const name of mine) await deleteBrokerCredential(name).catch(() => undefined);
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
