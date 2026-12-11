-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'ACCESS_DENIED_IP';
ALTER TYPE "AuditAction" ADD VALUE 'TEAM_IP_POLICY_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE 'TEAM_IP_POLICY_RESET';
ALTER TYPE "AuditAction" ADD VALUE 'USER_ACCOUNT_LOCKED';
ALTER TYPE "AuditAction" ADD VALUE 'USER_ACCOUNT_UNLOCKED';
ALTER TYPE "AuditAction" ADD VALUE 'USER_SESSIONS_REVOKED';

-- AlterTable
ALTER TABLE "users" ADD COLUMN     "session_version" INTEGER NOT NULL DEFAULT 0;

-- AlterTable
ALTER TABLE "teams" ADD COLUMN     "ip_allowlist" TEXT[] DEFAULT ARRAY[]::TEXT[],
ADD COLUMN     "ip_blocklist" TEXT[] DEFAULT ARRAY[]::TEXT[];

-- AlterTable
ALTER TABLE "auth_tokens" ADD COLUMN     "allowed_cidrs" TEXT[] DEFAULT ARRAY[]::TEXT[];

-- AlterTable
ALTER TABLE "api_tokens" ADD COLUMN     "allowed_cidrs" TEXT[] DEFAULT ARRAY[]::TEXT[];

