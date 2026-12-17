-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AlertMetric" ADD VALUE 'SSH_KEY_ADDED';
ALTER TYPE "AlertMetric" ADD VALUE 'SUDO_GRANTED';
ALTER TYPE "AlertMetric" ADD VALUE 'LOCAL_USER_ADDED';

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'HOST_ACCESS_KEY_ADDED';
ALTER TYPE "AuditAction" ADD VALUE 'HOST_ACCESS_KEY_REMOVED';
ALTER TYPE "AuditAction" ADD VALUE 'HOST_ACCESS_SUDO_GRANTED';
ALTER TYPE "AuditAction" ADD VALUE 'HOST_ACCESS_SUDO_REVOKED';
ALTER TYPE "AuditAction" ADD VALUE 'HOST_ACCESS_USER_ADDED';
ALTER TYPE "AuditAction" ADD VALUE 'HOST_ACCESS_USER_REMOVED';

-- AlterTable
ALTER TABLE "command_batches" ADD COLUMN     "host_access_op" TEXT;

-- AlterTable
ALTER TABLE "device_facts" ADD COLUMN     "host_access" JSONB;

