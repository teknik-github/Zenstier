-- AlterTable
ALTER TABLE "command_batches" ADD COLUMN     "patch_scope" TEXT;

-- AlterTable
ALTER TABLE "device_facts" ADD COLUMN     "reboot_required" BOOLEAN;

-- AlterTable
ALTER TABLE "schedules" ADD COLUMN     "patch_scope" TEXT;

-- Grant `device:patch` to the existing Owner, Admin and Operator system roles.
-- Additive only, as in *_grant_ai_use_to_system_roles.
UPDATE roles
SET permissions = array_append(permissions, 'device:patch')
WHERE is_system = true
  AND name IN ('Owner', 'Admin', 'Operator')
  AND NOT ('device:patch' = ANY(permissions));
