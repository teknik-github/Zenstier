-- Grant the new `ai:manage_memory` permission to existing system roles.
--
-- Same reasoning as 20260913120537_grant_ai_use_to_system_roles: a new
-- permission only reaches teams seeded afterwards, so without this every
-- existing Owner would lose the ability to curate the team's AI memory.
--
-- Additive only. Owner and Admin hold every other permission already; the
-- Operator and Viewer roles are left alone, since team memory steers what the
-- assistant proposes to everyone in the team.
UPDATE roles
SET permissions = array_append(permissions, 'ai:manage_memory')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('ai:manage_memory' = ANY(permissions));
