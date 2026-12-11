-- CreateEnum
CREATE TYPE "AgentRolloutStatus" AS ENUM ('RUNNING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED');

-- CreateEnum
CREATE TYPE "AgentRolloutDeviceState" AS ENUM ('PENDING', 'SENT', 'SUCCEEDED', 'FAILED', 'SKIPPED');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'AGENT_ROLLOUT_CREATED';
ALTER TYPE "AuditAction" ADD VALUE 'AGENT_ROLLOUT_PAUSED';
ALTER TYPE "AuditAction" ADD VALUE 'AGENT_ROLLOUT_RESUMED';
ALTER TYPE "AuditAction" ADD VALUE 'AGENT_ROLLOUT_CANCELLED';
ALTER TYPE "AuditAction" ADD VALUE 'AGENT_ROLLOUT_COMPLETED';
ALTER TYPE "AuditAction" ADD VALUE 'AGENT_ROLLOUT_FAILED';

-- CreateTable
CREATE TABLE "agent_rollouts" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "created_by_id" TEXT NOT NULL,
    "active_team_id" TEXT,
    "status" "AgentRolloutStatus" NOT NULL DEFAULT 'RUNNING',
    "targets" JSONB NOT NULL,
    "group_id" TEXT,
    "scope_label" TEXT NOT NULL,
    "canary_count" INTEGER NOT NULL,
    "canary_percent" INTEGER,
    "wave_size" INTEGER NOT NULL,
    "wave_interval_minutes" INTEGER NOT NULL,
    "failure_threshold_percent" INTEGER NOT NULL,
    "update_timeout_minutes" INTEGER NOT NULL DEFAULT 10,
    "soak_minutes" INTEGER NOT NULL DEFAULT 5,
    "halt_reason" TEXT,
    "paused_at" TIMESTAMP(3),
    "finished_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "agent_rollouts_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "agent_rollout_devices" (
    "id" TEXT NOT NULL,
    "rollout_id" TEXT NOT NULL,
    "device_id" TEXT NOT NULL,
    "position" INTEGER NOT NULL,
    "arch" TEXT,
    "from_version" TEXT,
    "target_version" TEXT,
    "state" "AgentRolloutDeviceState" NOT NULL DEFAULT 'PENDING',
    "wave" INTEGER,
    "command_id" TEXT,
    "sent_at" TIMESTAMP(3),
    "upgraded_at" TIMESTAMP(3),
    "upgraded_session_id" TEXT,
    "finished_at" TIMESTAMP(3),
    "error" TEXT,

    CONSTRAINT "agent_rollout_devices_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
-- active_team_id is set only while a rollout is RUNNING or PAUSED, so this
-- allows at most one active rollout per team (NULLs do not collide).
CREATE UNIQUE INDEX "agent_rollouts_active_team_id_key" ON "agent_rollouts"("active_team_id");

-- CreateIndex
CREATE INDEX "agent_rollouts_team_id_created_at_idx" ON "agent_rollouts"("team_id", "created_at");

-- CreateIndex
CREATE INDEX "agent_rollouts_status_idx" ON "agent_rollouts"("status");

-- CreateIndex
CREATE INDEX "agent_rollout_devices_state_idx" ON "agent_rollout_devices"("state");

-- CreateIndex
CREATE INDEX "agent_rollout_devices_device_id_idx" ON "agent_rollout_devices"("device_id");

-- CreateIndex
CREATE UNIQUE INDEX "agent_rollout_devices_rollout_id_device_id_key" ON "agent_rollout_devices"("rollout_id", "device_id");

-- AddForeignKey
ALTER TABLE "agent_rollouts" ADD CONSTRAINT "agent_rollouts_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "agent_rollouts" ADD CONSTRAINT "agent_rollouts_created_by_id_fkey" FOREIGN KEY ("created_by_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "agent_rollouts" ADD CONSTRAINT "agent_rollouts_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "device_groups"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "agent_rollout_devices" ADD CONSTRAINT "agent_rollout_devices_rollout_id_fkey" FOREIGN KEY ("rollout_id") REFERENCES "agent_rollouts"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "agent_rollout_devices" ADD CONSTRAINT "agent_rollout_devices_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;

