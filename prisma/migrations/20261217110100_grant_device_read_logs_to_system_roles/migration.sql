-- Grant the new `device:read_logs` permission to existing system roles.
--
-- Same reasoning as 20261216150000_grant_ai_manage_memory_to_system_roles: a
-- new permission only reaches teams seeded afterwards. Additive only, Owner
-- and Admin. Operator and Viewer are left alone: journald and /var/log hold
-- secrets often enough (tokens in URLs, failed-login usernames, application
-- dumps) that reading them is a deliberate grant.
UPDATE roles
SET permissions = array_append(permissions, 'device:read_logs')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('device:read_logs' = ANY(permissions));
