-- Remote logs: audit actions for log queries and live views, and the team
-- switch that lets the AI assistant's read_logs tool read device logs.
-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_LOGS_QUERIED';
ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_LOGS_FOLLOWED';

-- AlterTable
ALTER TABLE "teams" ADD COLUMN     "ai_log_access" BOOLEAN NOT NULL DEFAULT false;
