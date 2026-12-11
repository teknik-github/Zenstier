-- CreateEnum
CREATE TYPE "ScriptInterpreter" AS ENUM ('SH', 'BASH');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'SCRIPT_CREATED';
ALTER TYPE "AuditAction" ADD VALUE 'SCRIPT_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE 'SCRIPT_ARCHIVED';
ALTER TYPE "AuditAction" ADD VALUE 'SCRIPT_RESTORED';

-- CreateTable
CREATE TABLE "scripts" (
    "id" TEXT NOT NULL,
    "team_id" TEXT NOT NULL,
    "created_by_id" TEXT,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "latest_version" INTEGER NOT NULL DEFAULT 1,
    "archived_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "scripts_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "script_versions" (
    "id" TEXT NOT NULL,
    "script_id" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "body" TEXT NOT NULL,
    "interpreter" "ScriptInterpreter" NOT NULL DEFAULT 'SH',
    "parameters" JSONB NOT NULL DEFAULT '[]',
    "author_id" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "script_versions_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "scripts_team_id_idx" ON "scripts"("team_id");

-- CreateIndex
CREATE UNIQUE INDEX "scripts_team_id_name_key" ON "scripts"("team_id", "name");

-- CreateIndex
CREATE UNIQUE INDEX "script_versions_script_id_version_key" ON "script_versions"("script_id", "version");

-- AddForeignKey
ALTER TABLE "scripts" ADD CONSTRAINT "scripts_team_id_fkey" FOREIGN KEY ("team_id") REFERENCES "teams"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "scripts" ADD CONSTRAINT "scripts_created_by_id_fkey" FOREIGN KEY ("created_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "script_versions" ADD CONSTRAINT "script_versions_script_id_fkey" FOREIGN KEY ("script_id") REFERENCES "scripts"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "script_versions" ADD CONSTRAINT "script_versions_author_id_fkey" FOREIGN KEY ("author_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;


-- Grant `script:manage` to the existing Owner, Admin and Operator system
-- roles. Additive only, as in *_grant_ai_use_to_system_roles.
UPDATE roles
SET permissions = array_append(permissions, 'script:manage')
WHERE is_system = true
  AND name IN ('Owner', 'Admin', 'Operator')
  AND NOT ('script:manage' = ANY(permissions));
