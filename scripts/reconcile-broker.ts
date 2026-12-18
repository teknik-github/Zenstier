/**
 * Reconciles broker state against the database.
 *
 * The services keep both sides in step, but anything that edits the database
 * directly — a manual SQL fix, a restore from backup, an interrupted delete —
 * leaves credentials or roles behind on the broker. Those are exactly the
 * leftovers that matter: an orphaned device credential is a machine that can
 * still connect after it was removed.
 *
 * It also flags what `pnpm dynsec:verify` leaves behind when a run dies
 * before its cleanup: any client whose name starts with `test-` and the
 * suite's observer role. The observer can read every `zenstier/#` topic, so
 * a leftover is a credential with fleet-wide read access.
 *
 *   pnpm dynsec:reconcile          report only
 *   pnpm dynsec:reconcile --fix    remove the orphans and test leftovers
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { dynsec, assertDynsecOk } from "../src/server/infrastructure/mqtt/dynsec";
import {
  broadcastGroupName,
  broadcastRoleName,
} from "../src/server/infrastructure/mqtt/roles";

const FIX = process.argv.includes("--fix");

/** Names the ACL suite (scripts/verify-acl.ts) creates and removes. */
const TEST_CLIENT_PREFIX = "test-";
const TEST_ROLES = ["zenstier-acltest-observer"];

interface ListResponse {
  command: string;
  data?: { roles?: string[]; clients?: string[] };
}

async function main() {
  // Broker first, database second: rows are written before their broker
  // objects, so anything listed here already has its row when the database
  // is read, and a token or group created in between is never called an
  // orphan (the worker's sweep relies on the same order).
  const roleRes = (await dynsec.send([
    { command: "listRoles", count: -1 },
  ])) as ListResponse[];
  const clientRes = (await dynsec.send([
    { command: "listClients", count: -1 },
  ])) as ListResponse[];

  const [groups, tokens] = await Promise.all([
    prisma.deviceGroup.findMany({ select: { id: true, name: true } }),
    prisma.authToken.findMany({
      where: { status: { not: "REVOKED" } },
      select: { mqttUsername: true },
    }),
  ]);
  const knownGroups = new Set(groups.map((g) => g.id));
  const knownClients = new Set(tokens.map((t) => t.mqttUsername));

  const broadcastRoles = (roleRes[0]?.data?.roles ?? []).filter((r) =>
    r.startsWith("zenstier-bcast-"),
  );
  // Service accounts are seeded, not derived from a token, so exclude them.
  const deviceClients = (clientRes[0]?.data?.clients ?? []).filter(
    (c) => c.startsWith("dev-") && !knownClients.has(c),
  );

  const orphanRoles = broadcastRoles.filter(
    (r) => !knownGroups.has(r.replace("zenstier-bcast-", "")),
  );
  const testClients = (clientRes[0]?.data?.clients ?? []).filter((c) =>
    c.startsWith(TEST_CLIENT_PREFIX),
  );
  const testRoles = (roleRes[0]?.data?.roles ?? []).filter((r) => TEST_ROLES.includes(r));

  console.log(`groups in database:        ${groups.length}`);
  console.log(`broadcast roles on broker: ${broadcastRoles.length}`);
  console.log(`orphaned roles:            ${orphanRoles.length}`);
  console.log(`orphaned device creds:     ${deviceClients.length}`);
  console.log(`test leftovers:            ${testClients.length + testRoles.length}`);

  if (
    orphanRoles.length === 0 &&
    deviceClients.length === 0 &&
    testClients.length === 0 &&
    testRoles.length === 0
  ) {
    console.log("\n✓ broker and database agree");
    await prisma.$disconnect();
    process.exit(0);
  }

  for (const role of orphanRoles) console.log(`  role   ${role}`);
  for (const client of deviceClients) console.log(`  client ${client}`);
  for (const client of testClients) console.log(`  test client ${client}`);
  for (const role of testRoles) console.log(`  test role   ${role}`);

  if (!FIX) {
    console.log("\nRe-run with --fix to remove them.");
    await prisma.$disconnect();
    process.exit(1);
  }

  for (const role of orphanRoles) {
    const id = role.replace("zenstier-bcast-", "");
    assertDynsecOk(
      await dynsec.send([
        { command: "deleteGroup", groupname: broadcastGroupName(id) },
      ]),
      { tolerate: ["not found"] },
    );
    assertDynsecOk(
      await dynsec.send([
        { command: "deleteRole", rolename: broadcastRoleName(id) },
      ]),
      { tolerate: ["not found"] },
    );
    console.log(`  removed role ${role}`);
  }

  for (const client of deviceClients) {
    assertDynsecOk(
      await dynsec.send([{ command: "deleteClient", username: client }]),
      { tolerate: ["not found"] },
    );
    console.log(`  removed credential ${client}`);
  }

  for (const client of testClients) {
    assertDynsecOk(
      await dynsec.send([{ command: "deleteClient", username: client }]),
      { tolerate: ["not found"] },
    );
    console.log(`  removed test credential ${client}`);
  }
  for (const role of testRoles) {
    assertDynsecOk(
      await dynsec.send([{ command: "deleteRole", rolename: role }]),
      { tolerate: ["not found"] },
    );
    console.log(`  removed test role ${role}`);
  }

  console.log("\n✓ reconciled");
  await prisma.$disconnect();
  process.exit(0);
}

main().catch((err) => {
  console.error("reconcile failed:", err);
  process.exit(1);
});
