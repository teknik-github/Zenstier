-- Terminal recordings get their own permission, `terminal:read_transcripts`.
--
-- They used to be readable with `audit:read`, which the read-only Viewer role
-- (and Operator) hold, so every Viewer could replay what root shells printed:
-- secrets included. Owner and Admin keep access through this grant; Operator,
-- Viewer and custom roles lose it until someone grants the new permission.
--
-- Deliberately additive, like the other grant migrations: it never removes a
-- permission, so customised system roles keep their changes.
UPDATE roles
SET permissions = array_append(permissions, 'terminal:read_transcripts')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('terminal:read_transcripts' = ANY(permissions));
