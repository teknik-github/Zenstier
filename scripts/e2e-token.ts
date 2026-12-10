/** Issues an enrollment token for an existing user, by email. */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { createEnrollmentToken } from "../src/server/modules/tokens/token.service";

async function main() {
  const [email, name] = process.argv.slice(2);
  // An empty email means "whoever owns this install", so the script is not
  // tied to the account it happened to be written against.
  const user = email
    ? await prisma.user.findUnique({ where: { email } })
    : ((await prisma.user.findFirst({
        where: { memberships: { some: { team: { devices: { some: {} } } } } },
        orderBy: { createdAt: "asc" },
      })) ??
      (await prisma.user.findFirst({ orderBy: { createdAt: "asc" } })));
  if (!user) throw new Error(email ? `no user ${email}` : "no users exist yet");

  // A device belongs to a team, not just a user. Every parameter here is a
  // string, so passing them in the wrong order type-checks cleanly and only
  // fails at the database — hence the explicit lookup and named arguments.
  const membership = await prisma.teamMember.findFirst({
    where: { userId: user.id },
    orderBy: { joinedAt: "asc" },
    select: { teamId: true },
  });
  if (!membership) throw new Error(`user ${user.email} belongs to no team`);

  const token = await createEnrollmentToken(
    user.id,
    membership.teamId,
    name ?? "device",
    "cli",
  );
  console.log(JSON.stringify(token));
  await prisma.$disconnect();
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
