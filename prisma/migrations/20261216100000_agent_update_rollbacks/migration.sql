-- AlterEnum
ALTER TYPE "AuditAction" ADD VALUE 'AGENT_UPDATE_ROLLED_BACK';

-- CreateTable
CREATE TABLE "agent_update_rollbacks" (
    "id" TEXT NOT NULL,
    "device_id" TEXT NOT NULL,
    "from_version" TEXT NOT NULL,
    "to_version" TEXT NOT NULL,
    "code" TEXT,
    "reason" TEXT NOT NULL,
    "rolled_back_at" TIMESTAMP(3) NOT NULL,
    "reported_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "agent_update_rollbacks_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "agent_update_rollbacks_reported_at_idx" ON "agent_update_rollbacks"("reported_at");

-- CreateIndex
CREATE UNIQUE INDEX "agent_update_rollbacks_device_id_rolled_back_at_key" ON "agent_update_rollbacks"("device_id", "rolled_back_at");

-- AddForeignKey
ALTER TABLE "agent_update_rollbacks" ADD CONSTRAINT "agent_update_rollbacks_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;

