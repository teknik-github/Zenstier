-- Grant the new `maintenance:manage` permission to existing system roles.
--
-- Same reasoning as 20261216150000_grant_ai_manage_memory_to_system_roles: a
-- new permission only reaches teams seeded afterwards. Additive only, Owner
-- and Admin. Operator and Viewer are left alone: a maintenance window
-- silences alerts on the devices it covers, so it is a governance power, not
-- an everyday operating one.
UPDATE roles
SET permissions = array_append(permissions, 'maintenance:manage')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('maintenance:manage' = ANY(permissions));
