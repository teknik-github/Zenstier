-- CreateEnum
CREATE TYPE "ComplianceSeverity" AS ENUM ('INFO', 'WARNING', 'CRITICAL');

-- CreateEnum
CREATE TYPE "ComplianceStatus" AS ENUM ('PASS', 'FAIL', 'UNKNOWN');

-- CreateEnum
CREATE TYPE "ComplianceScope" AS ENUM ('ALL', 'GROUP');

-- AlterEnum
ALTER TYPE "AlertMetric" ADD VALUE 'COMPLIANCE';

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'COMPLIANCE_RULE_CREATED';
ALTER TYPE "AuditAction" ADD VALUE 'COMPLIANCE_RULE_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE 'COMPLIANCE_RULE_DELETED';

-- CreateTable
CREATE TABLE "compliance_rules" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "created_by_id" TEXT,
    "name" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "config" JSONB NOT NULL,
    "severity" "ComplianceSeverity" NOT NULL DEFAULT 'WARNING',
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "scope" "ComplianceScope" NOT NULL DEFAULT 'ALL',
    "group_id" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "compliance_rules_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "compliance_results" (
    "id" TEXT NOT NULL,
    "rule_id" TEXT NOT NULL,
    "device_id" TEXT NOT NULL,
    "status" "ComplianceStatus" NOT NULL,
    "detail" TEXT NOT NULL,
    "since" TIMESTAMP(3) NOT NULL,
    "evaluated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "compliance_results_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "compliance_transitions" (
    "id" TEXT NOT NULL,
    "rule_id" TEXT NOT NULL,
    "device_id" TEXT NOT NULL,
    "from_status" "ComplianceStatus",
    "to_status" "ComplianceStatus" NOT NULL,
    "detail" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "compliance_transitions_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "compliance_rules_team_id_idx" ON "compliance_rules"("team_id");

-- CreateIndex
CREATE INDEX "compliance_results_device_id_idx" ON "compliance_results"("device_id");

-- CreateIndex
CREATE INDEX "compliance_results_status_idx" ON "compliance_results"("status");

-- CreateIndex
CREATE UNIQUE INDEX "compliance_results_rule_id_device_id_key" ON "compliance_results"("rule_id", "device_id");

-- CreateIndex
CREATE INDEX "compliance_transitions_device_id_at_idx" ON "compliance_transitions"("device_id", "at");

-- CreateIndex
CREATE INDEX "compliance_transitions_rule_id_at_idx" ON "compliance_transitions"("rule_id", "at");

-- CreateIndex
CREATE INDEX "compliance_transitions_at_idx" ON "compliance_transitions"("at");

-- AddForeignKey
ALTER TABLE "compliance_rules" ADD CONSTRAINT "compliance_rules_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "compliance_rules" ADD CONSTRAINT "compliance_rules_created_by_id_fkey" FOREIGN KEY ("created_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "compliance_rules" ADD CONSTRAINT "compliance_rules_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "device_groups"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "compliance_results" ADD CONSTRAINT "compliance_results_rule_id_fkey" FOREIGN KEY ("rule_id") REFERENCES "compliance_rules"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "compliance_results" ADD CONSTRAINT "compliance_results_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "compliance_transitions" ADD CONSTRAINT "compliance_transitions_rule_id_fkey" FOREIGN KEY ("rule_id") REFERENCES "compliance_rules"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "compliance_transitions" ADD CONSTRAINT "compliance_transitions_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- Grant `compliance:manage` to the existing Owner and Admin system roles.
-- Additive only, as in *_grant_ai_use_to_system_roles: a customised role keeps
-- its changes, and Operator and Viewer are left alone (viewing results only
-- needs device:read).
UPDATE roles
SET permissions = array_append(permissions, 'compliance:manage')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('compliance:manage' = ANY(permissions));
