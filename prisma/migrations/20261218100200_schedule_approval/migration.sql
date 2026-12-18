-- Schedules no longer bypass four-eyes approval: activating one whose runs
-- the policy would hold is a SCHEDULE request decided by another member, and
-- every run re-checks the creator and the approval (SCHEDULE_PAUSED).
ALTER TYPE "ApprovalKind" ADD VALUE 'SCHEDULE';
ALTER TYPE "AuditAction" ADD VALUE 'SCHEDULE_PAUSED';

ALTER TABLE "schedules"
  ADD COLUMN "paused_reason" TEXT,
  ADD COLUMN "pending_approval_id" TEXT,
  ADD COLUMN "approved_request_id" TEXT,
  ADD COLUMN "approved_by_id" TEXT,
  ADD COLUMN "approved_at" TIMESTAMP(3),
  ADD COLUMN "approved_target_count" INTEGER;
