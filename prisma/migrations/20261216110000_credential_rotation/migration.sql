-- CreateEnum
CREATE TYPE "CredentialRotationState" AS ENUM ('REQUESTED', 'SENT', 'SWITCHED', 'COMPLETED', 'FAILED');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_CREDENTIAL_ROTATION_REQUESTED';
ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_CREDENTIAL_ROTATED';
ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_CREDENTIAL_ROTATION_FAILED';

-- AlterTable
ALTER TABLE "teams" ADD COLUMN     "credential_rotation_days" INTEGER;

-- AlterTable
ALTER TABLE "devices" ADD COLUMN     "credential_rotated_at" TIMESTAMP(3),
ADD COLUMN     "credential_rotation_error" TEXT,
ADD COLUMN     "credential_rotation_id" TEXT,
ADD COLUMN     "credential_rotation_requested_by" TEXT,
ADD COLUMN     "credential_rotation_state" "CredentialRotationState",
ADD COLUMN     "credential_rotation_updated_at" TIMESTAMP(3);

-- CreateIndex
CREATE INDEX "devices_credential_rotation_state_idx" ON "devices"("credential_rotation_state");


-- Grant `device:rotate_credential` to the existing Owner and Admin system
-- roles. Additive only, as in *_grant_ai_use_to_system_roles. Operator is left
-- alone, like `device:revoke`: credentials are managed by the roles that
-- manage the team.
UPDATE roles
SET permissions = array_append(permissions, 'device:rotate_credential')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('device:rotate_credential' = ANY(permissions));
