-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'TELEGRAM_GATEWAY_CONFIGURED';
ALTER TYPE "AuditAction" ADD VALUE 'TELEGRAM_GATEWAY_REMOVED';
ALTER TYPE "AuditAction" ADD VALUE 'TELEGRAM_LINKED';
ALTER TYPE "AuditAction" ADD VALUE 'TELEGRAM_UNLINKED';

-- CreateTable
CREATE TABLE "telegram_gateways" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "bot_id" TEXT NOT NULL,
    "bot_username" TEXT NOT NULL,
    "token_sealed" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "update_offset" BIGINT NOT NULL DEFAULT 0,
    "last_poll_at" TIMESTAMP(3),
    "last_error" TEXT,
    "created_by_id" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "telegram_gateways_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "telegram_links" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "user_id" TEXT NOT NULL,
    "telegram_user_id" BIGINT NOT NULL,
    "chat_id" BIGINT NOT NULL,
    "username" TEXT,
    "notify_approvals" BOOLEAN NOT NULL DEFAULT false,
    "ai_session_id" TEXT,
    "session_version" INTEGER NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_used_at" TIMESTAMP(3),

    CONSTRAINT "telegram_links_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "telegram_gateways_team_id_key" ON "telegram_gateways"("team_id");

-- CreateIndex
CREATE UNIQUE INDEX "telegram_gateways_bot_id_key" ON "telegram_gateways"("bot_id");

-- CreateIndex
CREATE UNIQUE INDEX "telegram_links_team_id_user_id_key" ON "telegram_links"("team_id", "user_id");

-- CreateIndex
CREATE UNIQUE INDEX "telegram_links_team_id_telegram_user_id_key" ON "telegram_links"("team_id", "telegram_user_id");

-- AddForeignKey
ALTER TABLE "telegram_gateways" ADD CONSTRAINT "telegram_gateways_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "telegram_links" ADD CONSTRAINT "telegram_links_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "telegram_links" ADD CONSTRAINT "telegram_links_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

