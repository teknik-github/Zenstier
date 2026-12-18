/**
 * Seals secrets that older versions stored in clear (currently: the alert
 * channel's Telegram bot token on Team). Idempotent; the worker also does it
 * at start. Needs AUTH_SECRET from .env, the key the values are sealed with.
 *
 *   pnpm secrets:seal
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { sealLegacyAlertBotTokens } from "../src/server/modules/alerts/alert.service";

async function main() {
  const sealed = await sealLegacyAlertBotTokens();
  const left = await prisma.team.count({
    where: { telegramBotToken: { not: null }, NOT: { telegramBotToken: { startsWith: "v1:" } } },
  });
  console.log(`sealed ${sealed} alert bot token(s); ${left} still in clear`);
  await prisma.$disconnect();
  process.exit(left === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("seal failed:", err);
  process.exit(1);
});
