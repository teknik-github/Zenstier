-- CreateEnum
CREATE TYPE "MaintenanceScope" AS ENUM ('ALL', 'GROUPS', 'DEVICES');

-- CreateEnum
CREATE TYPE "MaintenanceKind" AS ENUM ('ONE_OFF', 'RECURRING');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'MAINTENANCE_WINDOW_CREATED';
ALTER TYPE "AuditAction" ADD VALUE 'MAINTENANCE_WINDOW_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE 'MAINTENANCE_WINDOW_DELETED';
ALTER TYPE "AuditAction" ADD VALUE 'ALERT_SUPPRESSED';
ALTER TYPE "AuditAction" ADD VALUE 'SCHEDULE_RUN_SKIPPED';

-- AlterTable
ALTER TABLE "schedules" ADD COLUMN     "maintenance_only" BOOLEAN NOT NULL DEFAULT false;

-- AlterTable
ALTER TABLE "alert_rule_states" ADD COLUMN     "suppressed_at" TIMESTAMP(3);

-- AlterTable
ALTER TABLE "agent_rollouts" ADD COLUMN     "maintenance_only" BOOLEAN NOT NULL DEFAULT false;

-- CreateTable
CREATE TABLE "maintenance_windows" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "created_by_id" TEXT,
    "updated_by_id" TEXT,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL DEFAULT '',
    "scope" "MaintenanceScope" NOT NULL DEFAULT 'ALL',
    "group_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "device_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "kind" "MaintenanceKind" NOT NULL DEFAULT 'ONE_OFF',
    "starts_at" TIMESTAMP(3),
    "ends_at" TIMESTAMP(3),
    "cron" TEXT,
    "duration_minutes" INTEGER,
    "until" TIMESTAMP(3),
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "suppress_alerts" BOOLEAN NOT NULL DEFAULT true,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "maintenance_windows_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "maintenance_suppressions" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "window_id" TEXT,
    "window_name" TEXT NOT NULL,
    "rule_id" TEXT NOT NULL,
    "rule_name" TEXT NOT NULL,
    "metric" "AlertMetric" NOT NULL,
    "device_id" TEXT NOT NULL,
    "device_name" TEXT NOT NULL,
    "count" INTEGER NOT NULL DEFAULT 1,
    "first_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_detail" TEXT,

    CONSTRAINT "maintenance_suppressions_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "maintenance_windows_team_id_enabled_idx" ON "maintenance_windows"("team_id", "enabled");

-- CreateIndex
CREATE INDEX "maintenance_suppressions_team_id_last_at_idx" ON "maintenance_suppressions"("team_id", "last_at");

-- CreateIndex
CREATE UNIQUE INDEX "maintenance_suppressions_window_id_rule_id_device_id_key" ON "maintenance_suppressions"("window_id", "rule_id", "device_id");

-- AddForeignKey
ALTER TABLE "maintenance_windows" ADD CONSTRAINT "maintenance_windows_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "maintenance_windows" ADD CONSTRAINT "maintenance_windows_created_by_id_fkey" FOREIGN KEY ("created_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "maintenance_suppressions" ADD CONSTRAINT "maintenance_suppressions_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "maintenance_suppressions" ADD CONSTRAINT "maintenance_suppressions_window_id_fkey" FOREIGN KEY ("window_id") REFERENCES "maintenance_windows"("id") ON DELETE SET NULL ON UPDATE CASCADE;

