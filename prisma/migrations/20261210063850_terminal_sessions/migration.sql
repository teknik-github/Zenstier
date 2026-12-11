-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'TERMINAL_OPENED';
ALTER TYPE "AuditAction" ADD VALUE 'TERMINAL_CLOSED';

-- CreateTable
CREATE TABLE "terminal_sessions" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "user_id" TEXT NOT NULL,
    "device_id" TEXT NOT NULL,
    "cols" INTEGER NOT NULL,
    "rows" INTEGER NOT NULL,
    "opened_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_activity_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "closed_at" TIMESTAMP(3),
    "close_reason" TEXT,
    "exit_code" INTEGER,
    "transcript_bytes" INTEGER NOT NULL DEFAULT 0,
    "transcript_full" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "terminal_sessions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "terminal_output" (
    "id" BIGSERIAL NOT NULL,
    "session_id" TEXT NOT NULL,
    "seq" INTEGER NOT NULL,
    "data" BYTEA NOT NULL,

    CONSTRAINT "terminal_output_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "terminal_sessions_device_id_opened_at_idx" ON "terminal_sessions"("device_id", "opened_at");

-- CreateIndex
CREATE INDEX "terminal_sessions_team_id_opened_at_idx" ON "terminal_sessions"("team_id", "opened_at");

-- CreateIndex
CREATE INDEX "terminal_sessions_closed_at_idx" ON "terminal_sessions"("closed_at");

-- CreateIndex
CREATE UNIQUE INDEX "terminal_output_session_id_seq_key" ON "terminal_output"("session_id", "seq");

-- AddForeignKey
ALTER TABLE "terminal_sessions" ADD CONSTRAINT "terminal_sessions_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "terminal_sessions" ADD CONSTRAINT "terminal_sessions_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "terminal_sessions" ADD CONSTRAINT "terminal_sessions_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "terminal_output" ADD CONSTRAINT "terminal_output_session_id_fkey" FOREIGN KEY ("session_id") REFERENCES "terminal_sessions"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Grant `terminal:open` to the existing Owner and Admin system roles.
-- Additive only, as in *_grant_ai_use_to_system_roles.
UPDATE roles
SET permissions = array_append(permissions, 'terminal:open')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('terminal:open' = ANY(permissions));
