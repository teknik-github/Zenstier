-- Grant the new `ai:automate` and `ai:manage_runbooks` permissions to existing
-- system roles.
--
-- Same reasoning as 20261216150000_grant_ai_manage_memory_to_system_roles: a
-- new permission only reaches teams seeded afterwards. Additive only, Owner
-- and Admin. Operator and Viewer are left alone: automation runs the
-- assistant unattended under a member's identity and posts to team channels,
-- and accepted runbooks are handed to the assistant for everyone in the team.
UPDATE roles
SET permissions = array_append(permissions, 'ai:automate')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('ai:automate' = ANY(permissions));

UPDATE roles
SET permissions = array_append(permissions, 'ai:manage_runbooks')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('ai:manage_runbooks' = ANY(permissions));
