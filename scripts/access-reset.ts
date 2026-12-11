/**
 * Break-glass: clears a team's IP allowlist and blocklist.
 *
 *   pnpm access:reset <team-slug>
 *
 * For when a team's list has locked everyone out, its last settings manager
 * included. It needs a shell on the server and the database credentials in
 * .env, which is exactly who should be able to do this. The reset is written
 * to the team's audit log. The team slug is shown under Team → Settings
 * ("Identifier").
 *
 * BLOCKED_IPS and TRUSTED_PROXIES are environment settings; change those in
 * .env and restart instead.
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { resetTeamIpPolicy } from "../src/server/modules/access/team-ip-policy.service";

async function main() {
  const [slug] = process.argv.slice(2);
  if (!slug) {
    console.error("usage: pnpm access:reset <team-slug>");
    const teams = await prisma.team.findMany({
      where: {
        OR: [{ ipAllowlist: { isEmpty: false } }, { ipBlocklist: { isEmpty: false } }],
      },
      select: { slug: true, name: true },
      orderBy: { name: "asc" },
    });
    if (teams.length) {
      console.error("\nTeams with IP restrictions:");
      for (const t of teams) console.error(`  ${t.slug}  (${t.name})`);
    }
    await prisma.$disconnect();
    process.exit(1);
  }

  try {
    const { name, previous } = await resetTeamIpPolicy(slug);
    console.log(`Cleared the IP restrictions of "${name}" (${slug}).`);
    console.log(`  allowlist was: ${previous.allowlist.join(", ") || "(empty)"}`);
    console.log(`  blocklist was: ${previous.blocklist.join(", ") || "(empty)"}`);
    console.log("Any address may use the team again. The reset is in the team's audit log.");
  } catch (err) {
    console.error((err as Error).message);
    process.exitCode = 1;
  }
  await prisma.$disconnect();
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
