-- CreateEnum
CREATE TYPE "TransferDirection" AS ENUM ('PUSH', 'PULL');

-- CreateEnum
CREATE TYPE "TransferStatus" AS ENUM ('PENDING', 'IN_PROGRESS', 'COMPLETED', 'FAILED', 'EXPIRED');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'FILE_TRANSFER_REQUESTED';
ALTER TYPE "AuditAction" ADD VALUE 'FILE_DOWNLOADED';

-- CreateTable
CREATE TABLE "file_transfers" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "user_id" TEXT NOT NULL,
    "device_id" TEXT NOT NULL,
    "command_id" TEXT NOT NULL,
    "direction" "TransferDirection" NOT NULL,
    "remote_path" TEXT NOT NULL,
    "mode" INTEGER,
    "size" BIGINT,
    "sha256" TEXT,
    "status" "TransferStatus" NOT NULL DEFAULT 'PENDING',
    "error" TEXT,
    "storage_key" TEXT,
    "token_hash" TEXT NOT NULL,
    "token_used_at" TIMESTAMP(3),
    "expires_at" TIMESTAMP(3) NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "file_transfers_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "file_transfers_command_id_key" ON "file_transfers"("command_id");

-- CreateIndex
CREATE UNIQUE INDEX "file_transfers_token_hash_key" ON "file_transfers"("token_hash");

-- CreateIndex
CREATE INDEX "file_transfers_device_id_created_at_idx" ON "file_transfers"("device_id", "created_at");

-- CreateIndex
CREATE INDEX "file_transfers_team_id_created_at_idx" ON "file_transfers"("team_id", "created_at");

-- AddForeignKey
ALTER TABLE "file_transfers" ADD CONSTRAINT "file_transfers_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "file_transfers" ADD CONSTRAINT "file_transfers_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "file_transfers" ADD CONSTRAINT "file_transfers_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "file_transfers" ADD CONSTRAINT "file_transfers_command_id_fkey" FOREIGN KEY ("command_id") REFERENCES "command_history"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Grant `file:transfer` to the existing Owner, Admin and Operator system roles
-- (the roles that can already run commands, which is equivalent power).
-- Additive only, as in *_grant_ai_use_to_system_roles.
UPDATE roles
SET permissions = array_append(permissions, 'file:transfer')
WHERE is_system = true
  AND name IN ('Owner', 'Admin', 'Operator')
  AND NOT ('file:transfer' = ANY(permissions));
