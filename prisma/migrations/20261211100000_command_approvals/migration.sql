-- CreateEnum
CREATE TYPE "ApprovalMode" AS ENUM ('OFF', 'CONDITIONAL', 'ALL');

-- CreateEnum
CREATE TYPE "ApprovalStatus" AS ENUM ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED', 'FAILED');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'COMMAND_APPROVAL_REQUESTED';
ALTER TYPE "AuditAction" ADD VALUE 'COMMAND_APPROVAL_APPROVED';
ALTER TYPE "AuditAction" ADD VALUE 'COMMAND_APPROVAL_REJECTED';
ALTER TYPE "AuditAction" ADD VALUE 'COMMAND_APPROVAL_EXPIRED';
ALTER TYPE "AuditAction" ADD VALUE 'COMMAND_APPROVAL_CANCELLED';

-- AlterTable
ALTER TABLE "teams" ADD COLUMN     "approval_device_threshold" INTEGER,
ADD COLUMN     "approval_mode" "ApprovalMode" NOT NULL DEFAULT 'OFF',
ADD COLUMN     "approval_patterns" TEXT[] DEFAULT ARRAY[]::TEXT[],
ADD COLUMN     "approval_ttl_minutes" INTEGER NOT NULL DEFAULT 60;

-- AlterTable
ALTER TABLE "roles" ADD COLUMN     "command_allowlist" TEXT[] DEFAULT ARRAY[]::TEXT[];

-- CreateTable
CREATE TABLE "command_approval_requests" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "requester_id" TEXT NOT NULL,
    "command" TEXT NOT NULL,
    "device_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "group_id" TEXT,
    "use_broadcast_topic" BOOLEAN NOT NULL DEFAULT false,
    "timeout_ms" INTEGER NOT NULL,
    "target_device_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "reasons" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "reason" TEXT,
    "api_token_id" TEXT,
    "dispatch_origin" JSONB,
    "status" "ApprovalStatus" NOT NULL DEFAULT 'PENDING',
    "expires_at" TIMESTAMP(3) NOT NULL,
    "decided_by_id" TEXT,
    "decided_at" TIMESTAMP(3),
    "decision_note" TEXT,
    "batch_id" TEXT,
    "error" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "command_approval_requests_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "command_approval_requests_team_id_status_created_at_idx" ON "command_approval_requests"("team_id", "status", "created_at");

-- CreateIndex
CREATE INDEX "command_approval_requests_status_expires_at_idx" ON "command_approval_requests"("status", "expires_at");

-- AddForeignKey
ALTER TABLE "command_approval_requests" ADD CONSTRAINT "command_approval_requests_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "command_approval_requests" ADD CONSTRAINT "command_approval_requests_requester_id_fkey" FOREIGN KEY ("requester_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "command_approval_requests" ADD CONSTRAINT "command_approval_requests_decided_by_id_fkey" FOREIGN KEY ("decided_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;


-- Grant the new `command:approve` permission to the existing Owner and Admin
-- system roles. Additive only, as in *_grant_ai_use_to_system_roles.
UPDATE roles
SET permissions = array_append(permissions, 'command:approve')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('command:approve' = ANY(permissions));
