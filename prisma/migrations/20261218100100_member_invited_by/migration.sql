-- Who invited each member, so nobody approves a request made by the member
-- who brought them in (shadow accounts), and which account used an invite.
ALTER TABLE "team_members" ADD COLUMN "invited_by_id" TEXT;
ALTER TABLE "team_invites" ADD COLUMN "accepted_by_id" TEXT;

ALTER TABLE "team_members" ADD CONSTRAINT "team_members_invited_by_id_fkey"
  FOREIGN KEY ("invited_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Backfill from accepted invites: the invite row still names its inviter and
-- the address it was accepted with.
UPDATE "team_members" AS m
   SET "invited_by_id" = i."invited_by_id"
  FROM "team_invites" AS i, "users" AS u
 WHERE i."team_id" = m."team_id"
   AND u."id" = m."user_id"
   AND lower(u."email") = i."email"
   AND i."accepted_at" IS NOT NULL
   AND i."invited_by_id" <> m."user_id";

UPDATE "team_invites" AS i
   SET "accepted_by_id" = u."id"
  FROM "users" AS u
 WHERE i."accepted_at" IS NOT NULL
   AND lower(u."email") = i."email";
