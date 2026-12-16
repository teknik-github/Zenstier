-- CreateEnum
CREATE TYPE "IntegrityState" AS ENUM ('OK', 'SUSPECTED');

-- AlterEnum
ALTER TYPE "AlertMetric" ADD VALUE 'TAMPER';

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_TAMPER_SUSPECTED';
ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_TAMPER_ACKNOWLEDGED';

-- CreateTable
CREATE TABLE "device_integrity" (
    "device_id" TEXT NOT NULL,
    "state" "IntegrityState" NOT NULL DEFAULT 'OK',
    "baseline" JSONB NOT NULL,
    "baseline_at" TIMESTAMP(3) NOT NULL,
    "reported" JSONB NOT NULL,
    "reported_at" TIMESTAMP(3) NOT NULL,
    "binary_verdict" TEXT NOT NULL,
    "reasons" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "suspected_at" TIMESTAMP(3),
    "acknowledged_at" TIMESTAMP(3),
    "acknowledged_by" TEXT,
    "expected_binary" JSONB,
    "previous_binary" JSONB,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "device_integrity_pkey" PRIMARY KEY ("device_id")
);

-- CreateTable
CREATE TABLE "agent_release_hashes" (
    "id" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "arch" TEXT NOT NULL,
    "sha256" TEXT NOT NULL,
    "first_seen_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "agent_release_hashes_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "device_integrity_state_idx" ON "device_integrity"("state");

-- CreateIndex
CREATE INDEX "agent_release_hashes_version_arch_idx" ON "agent_release_hashes"("version", "arch");

-- CreateIndex
CREATE UNIQUE INDEX "agent_release_hashes_version_arch_sha256_key" ON "agent_release_hashes"("version", "arch", "sha256");

-- AddForeignKey
ALTER TABLE "device_integrity" ADD CONSTRAINT "device_integrity_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;



-- Grant `device:manage_integrity` (accept a device's current agent state as
-- its new integrity baseline) to the existing Owner and Admin system roles.
-- Additive only, as in *_grant_ai_use_to_system_roles. Operator is left
-- alone: accepting a suspected tamper is a security decision.
UPDATE roles
SET permissions = array_append(permissions, 'device:manage_integrity')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('device:manage_integrity' = ANY(permissions));
