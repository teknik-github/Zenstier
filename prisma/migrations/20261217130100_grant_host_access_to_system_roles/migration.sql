-- Grant the new `host_access:manage` permission to existing system roles.
--
-- Same reasoning as 20261216150000_grant_ai_manage_memory_to_system_roles: a
-- new permission only reaches teams seeded afterwards. Additive only, Owner
-- and Admin. Operator and Viewer are left alone: adding an SSH key to an
-- account (or root) grants login access, which is not something the Operator
-- role was given before. Viewing access stays with device:read.
UPDATE roles
SET permissions = array_append(permissions, 'host_access:manage')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('host_access:manage' = ANY(permissions));
