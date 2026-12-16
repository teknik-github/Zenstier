-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AlertMetric" ADD VALUE 'NEW_DEVICE_IP';
ALTER TYPE "AlertMetric" ADD VALUE 'DEVICE_IP_BLOCKED';

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_IP_CHANGED';
ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_CONNECTION_BLOCKED';
ALTER TYPE "AuditAction" ADD VALUE 'DEVICE_IP_POLICY_UPDATED';

-- AlterTable
ALTER TABLE "teams" ADD COLUMN     "device_allowed_cidrs" TEXT[] DEFAULT ARRAY[]::TEXT[];

-- AlterTable
ALTER TABLE "devices" ADD COLUMN     "allowed_cidrs" TEXT[] DEFAULT ARRAY[]::TEXT[],
ADD COLUMN     "ip_policy_inherit" BOOLEAN NOT NULL DEFAULT true,
ADD COLUMN     "last_broker_ip" TEXT,
ADD COLUMN     "last_broker_ip_at" TIMESTAMP(3);

-- CreateTable
CREATE TABLE "device_ip_observations" (
    "id" TEXT NOT NULL,
    "device_id" TEXT NOT NULL,
    "ip" TEXT NOT NULL,
    "first_seen_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_connected_at" TIMESTAMP(3),
    "connect_count" INTEGER NOT NULL DEFAULT 0,
    "last_blocked_at" TIMESTAMP(3),
    "blocked_count" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "device_ip_observations_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "device_ip_observations_device_id_ip_key" ON "device_ip_observations"("device_id", "ip");

-- AddForeignKey
ALTER TABLE "device_ip_observations" ADD CONSTRAINT "device_ip_observations_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- Grant `device:manage_network` to the existing Owner and Admin system roles.
-- Additive only, as in *_grant_ai_use_to_system_roles. Operator is left alone,
-- like `device:revoke`: a wrong allowlist disconnects the device.
UPDATE roles
SET permissions = array_append(permissions, 'device:manage_network')
WHERE is_system = true
  AND name IN ('Owner', 'Admin')
  AND NOT ('device:manage_network' = ANY(permissions));
