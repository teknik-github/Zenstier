-- Grant the new `vuln:manage` permission to existing system roles.
--
-- Same reasoning as 20261216150000_grant_ai_manage_memory_to_system_roles: a
-- new permission only reaches teams seeded afterwards. Additive only, Owner
-- and Admin. Operator and Viewer are left alone: ignoring an advisory hides
-- it from everyone in the team and silences its alerts. Seeing findings only
-- needs device:read.
UPDATE roles
SET permissions = array_append(permissions, 'vuln:manage')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('vuln:manage' = ANY(permissions));
