/**
 * Seals TOTP secrets stored in clear by versions before sealing.
 *
 * The dashboard already reads both forms and seals a clear secret the first
 * time it is used, so this is only needed to stop a database dump revealing
 * the secrets of accounts that have not signed in since the upgrade. Needs
 * AUTH_SECRET (the key is derived from it), so it cannot be an SQL migration.
 * Safe to run more than once, and beside a running dashboard.
 *
 *   pnpm totp:seal
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { sealLegacyTotpSecrets } from "../src/server/modules/auth/totp.service";

async function main() {
  const { sealed, skipped } = await sealLegacyTotpSecrets();
  console.log(`Sealed ${sealed} TOTP secret${sealed === 1 ? "" : "s"}${skipped ? `, ${skipped} changed underneath and left for next time` : ""}.`);
  await prisma.$disconnect();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
