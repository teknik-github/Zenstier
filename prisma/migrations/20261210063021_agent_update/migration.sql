-- AlterEnum
ALTER TYPE "AuditAction" ADD VALUE 'AGENT_UPDATE_REQUESTED';

-- Grant `device:update_agent` to the existing Owner and Admin system roles.
-- Additive only, as in *_grant_ai_use_to_system_roles.
UPDATE roles
SET permissions = array_append(permissions, 'device:update_agent')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('device:update_agent' = ANY(permissions));
