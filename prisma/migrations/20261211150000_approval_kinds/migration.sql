-- CreateEnum
CREATE TYPE "ApprovalKind" AS ENUM ('COMMAND', 'TERMINAL', 'FILE_PUSH', 'FILE_PULL', 'AGENT_UPDATE', 'POLICY_CHANGE');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'APPROVAL_POLICY_UNREVIEWED';
ALTER TYPE "AuditAction" ADD VALUE 'SCHEDULE_PAUSED_BY_POLICY';

-- AlterTable
ALTER TABLE "teams" ADD COLUMN     "approval_for_file_push" BOOLEAN NOT NULL DEFAULT true,
ADD COLUMN     "approval_for_terminal" BOOLEAN NOT NULL DEFAULT true;

-- AlterTable
ALTER TABLE "command_approval_requests" ADD COLUMN     "grant_expires_at" TIMESTAMP(3),
ADD COLUMN     "grant_used_at" TIMESTAMP(3),
ADD COLUMN     "kind" "ApprovalKind" NOT NULL DEFAULT 'COMMAND',
ADD COLUMN     "payload" JSONB;

