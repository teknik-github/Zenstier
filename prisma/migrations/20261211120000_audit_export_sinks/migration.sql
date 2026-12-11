-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'AUDIT_EXPORTED';
ALTER TYPE "AuditAction" ADD VALUE 'AUDIT_SINK_CREATED';
ALTER TYPE "AuditAction" ADD VALUE 'AUDIT_SINK_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE 'AUDIT_SINK_DELETED';

-- CreateTable
CREATE TABLE "audit_sinks" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "secret" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "cursor_at" TIMESTAMP(3) NOT NULL,
    "cursor_id" TEXT NOT NULL DEFAULT '',
    "delivered_count" INTEGER NOT NULL DEFAULT 0,
    "last_attempt_at" TIMESTAMP(3),
    "last_success_at" TIMESTAMP(3),
    "last_error" TEXT,
    "consecutive_failures" INTEGER NOT NULL DEFAULT 0,
    "next_attempt_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "audit_sinks_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "audit_sinks_team_id_idx" ON "audit_sinks"("team_id");

-- CreateIndex
CREATE INDEX "audit_sinks_enabled_next_attempt_at_idx" ON "audit_sinks"("enabled", "next_attempt_at");

-- AddForeignKey
ALTER TABLE "audit_sinks" ADD CONSTRAINT "audit_sinks_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;
