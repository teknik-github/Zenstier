-- AlterTable
ALTER TABLE "command_batches" ADD COLUMN     "firewall_op" TEXT;

-- AlterTable
ALTER TABLE "device_facts" ADD COLUMN     "fail2ban" JSONB,
ADD COLUMN     "firewall" JSONB;

-- Grant `firewall:manage` to the existing Owner and Admin system roles.
-- Additive only, as in *_grant_ai_use_to_system_roles. Operator is left
-- alone: firewall changes can cut a host off, so they start with the roles
-- that manage the team.
UPDATE roles
SET permissions = array_append(permissions, 'firewall:manage')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('firewall:manage' = ANY(permissions));
