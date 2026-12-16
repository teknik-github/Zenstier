-- AI automation: alert-triggered investigations, scheduled AI tasks and the
-- runbook library with versions and model drafts awaiting review.
-- CreateEnum
CREATE TYPE "AiRunStatus" AS ENUM ('QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'SKIPPED');

-- CreateEnum
CREATE TYPE "RunbookDraftStatus" AS ENUM ('PROPOSED', 'ACCEPTED', 'REJECTED');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'AI_INVESTIGATION_RUN';
ALTER TYPE "AuditAction" ADD VALUE 'AI_INVESTIGATION_SKIPPED';
ALTER TYPE "AuditAction" ADD VALUE 'AI_TASK_CREATED';
ALTER TYPE "AuditAction" ADD VALUE 'AI_TASK_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE 'AI_TASK_DELETED';
ALTER TYPE "AuditAction" ADD VALUE 'AI_TASK_RUN';
ALTER TYPE "AuditAction" ADD VALUE 'RUNBOOK_PROPOSED';
ALTER TYPE "AuditAction" ADD VALUE 'RUNBOOK_ACCEPTED';
ALTER TYPE "AuditAction" ADD VALUE 'RUNBOOK_REJECTED';
ALTER TYPE "AuditAction" ADD VALUE 'RUNBOOK_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE 'RUNBOOK_DELETED';

-- AlterTable
ALTER TABLE "alert_rules" ADD COLUMN     "ai_investigate" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "ai_run_as_user_id" TEXT;

-- CreateTable
CREATE TABLE "ai_investigations" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "rule_id" TEXT,
    "device_id" TEXT,
    "rule_name" TEXT NOT NULL,
    "device_name" TEXT NOT NULL,
    "metric" "AlertMetric" NOT NULL,
    "fired_at" TIMESTAMP(3) NOT NULL,
    "detail" TEXT NOT NULL DEFAULT '',
    "run_as_user_id" TEXT,
    "status" "AiRunStatus" NOT NULL DEFAULT 'QUEUED',
    "reason" TEXT,
    "session_id" TEXT,
    "diagnosis" TEXT NOT NULL DEFAULT '',
    "proposals" INTEGER NOT NULL DEFAULT 0,
    "prompt_tokens" INTEGER NOT NULL DEFAULT 0,
    "completion_tokens" INTEGER NOT NULL DEFAULT 0,
    "delivered" BOOLEAN NOT NULL DEFAULT false,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "started_at" TIMESTAMP(3),
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "ai_investigations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ai_tasks" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "user_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "prompt" TEXT NOT NULL,
    "device_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "cron" TEXT NOT NULL,
    "status" "ScheduleStatus" NOT NULL DEFAULT 'ACTIVE',
    "notify" BOOLEAN NOT NULL DEFAULT false,
    "webhook_url" TEXT,
    "next_run_at" TIMESTAMP(3),
    "manual_run_requested_at" TIMESTAMP(3),
    "last_run_at" TIMESTAMP(3),
    "last_status" TEXT,
    "paused_reason" TEXT,
    "run_count" INTEGER NOT NULL DEFAULT 0,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ai_tasks_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ai_task_runs" (
    "id" TEXT NOT NULL,
    "task_id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "user_id" TEXT NOT NULL,
    "trigger" TEXT NOT NULL DEFAULT 'schedule',
    "status" "AiRunStatus" NOT NULL DEFAULT 'RUNNING',
    "reason" TEXT,
    "session_id" TEXT,
    "output" TEXT NOT NULL DEFAULT '',
    "proposals" INTEGER NOT NULL DEFAULT 0,
    "prompt_tokens" INTEGER NOT NULL DEFAULT 0,
    "completion_tokens" INTEGER NOT NULL DEFAULT 0,
    "delivered" BOOLEAN NOT NULL DEFAULT false,
    "started_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "ai_task_runs_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "runbooks" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "when_to_use" TEXT NOT NULL,
    "steps" TEXT NOT NULL,
    "tags" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "script_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "version" INTEGER NOT NULL DEFAULT 1,
    "created_by_id" TEXT,
    "updated_by_id" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "runbooks_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "runbook_versions" (
    "id" TEXT NOT NULL,
    "runbook_id" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "title" TEXT NOT NULL,
    "when_to_use" TEXT NOT NULL,
    "steps" TEXT NOT NULL,
    "tags" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "script_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "source" TEXT NOT NULL DEFAULT 'user',
    "author_id" TEXT,
    "reviewer_id" TEXT,
    "session_id" TEXT,
    "draft_id" TEXT,
    "change_note" TEXT NOT NULL DEFAULT '',
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "runbook_versions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "runbook_drafts" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "runbook_id" TEXT,
    "base_version" INTEGER,
    "title" TEXT NOT NULL,
    "when_to_use" TEXT NOT NULL,
    "steps" TEXT NOT NULL,
    "tags" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "script_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "rationale" TEXT NOT NULL DEFAULT '',
    "status" "RunbookDraftStatus" NOT NULL DEFAULT 'PROPOSED',
    "proposed_by_id" TEXT,
    "session_id" TEXT,
    "channel" TEXT NOT NULL DEFAULT 'web',
    "reviewed_by_id" TEXT,
    "review_note" TEXT,
    "reviewed_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "runbook_drafts_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "ai_investigations_team_id_created_at_idx" ON "ai_investigations"("team_id", "created_at");

-- CreateIndex
CREATE INDEX "ai_investigations_status_created_at_idx" ON "ai_investigations"("status", "created_at");

-- CreateIndex
CREATE INDEX "ai_investigations_device_id_created_at_idx" ON "ai_investigations"("device_id", "created_at");

-- CreateIndex
CREATE UNIQUE INDEX "ai_investigations_rule_id_device_id_fired_at_key" ON "ai_investigations"("rule_id", "device_id", "fired_at");

-- CreateIndex
CREATE INDEX "ai_tasks_team_id_idx" ON "ai_tasks"("team_id");

-- CreateIndex
CREATE INDEX "ai_tasks_status_next_run_at_idx" ON "ai_tasks"("status", "next_run_at");

-- CreateIndex
CREATE INDEX "ai_task_runs_task_id_started_at_idx" ON "ai_task_runs"("task_id", "started_at");

-- CreateIndex
CREATE INDEX "ai_task_runs_status_started_at_idx" ON "ai_task_runs"("status", "started_at");

-- CreateIndex
CREATE INDEX "runbooks_team_id_idx" ON "runbooks"("team_id");

-- CreateIndex
CREATE UNIQUE INDEX "runbook_versions_runbook_id_version_key" ON "runbook_versions"("runbook_id", "version");

-- CreateIndex
CREATE INDEX "runbook_drafts_team_id_status_idx" ON "runbook_drafts"("team_id", "status");

-- AddForeignKey
ALTER TABLE "ai_investigations" ADD CONSTRAINT "ai_investigations_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ai_investigations" ADD CONSTRAINT "ai_investigations_rule_id_fkey" FOREIGN KEY ("rule_id") REFERENCES "alert_rules"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ai_tasks" ADD CONSTRAINT "ai_tasks_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ai_tasks" ADD CONSTRAINT "ai_tasks_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ai_task_runs" ADD CONSTRAINT "ai_task_runs_task_id_fkey" FOREIGN KEY ("task_id") REFERENCES "ai_tasks"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "runbooks" ADD CONSTRAINT "runbooks_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "runbook_versions" ADD CONSTRAINT "runbook_versions_runbook_id_fkey" FOREIGN KEY ("runbook_id") REFERENCES "runbooks"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "runbook_drafts" ADD CONSTRAINT "runbook_drafts_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "runbook_drafts" ADD CONSTRAINT "runbook_drafts_runbook_id_fkey" FOREIGN KEY ("runbook_id") REFERENCES "runbooks"("id") ON DELETE CASCADE ON UPDATE CASCADE;

