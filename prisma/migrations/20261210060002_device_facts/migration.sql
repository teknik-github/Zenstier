-- CreateTable
CREATE TABLE "device_facts" (
    "device_id" TEXT NOT NULL,
    "package_manager" TEXT,
    "packages_total" INTEGER NOT NULL DEFAULT 0,
    "pending_updates" INTEGER NOT NULL DEFAULT 0,
    "security_updates" INTEGER NOT NULL DEFAULT 0,
    "packages" JSONB NOT NULL DEFAULT '[]',
    "updates" JSONB NOT NULL DEFAULT '[]',
    "services" JSONB NOT NULL DEFAULT '[]',
    "listeners" JSONB NOT NULL DEFAULT '[]',
    "errors" JSONB,
    "truncated" BOOLEAN NOT NULL DEFAULT false,
    "collected_at" TIMESTAMP(3),
    "requested_at" TIMESTAMP(3),

    CONSTRAINT "device_facts_pkey" PRIMARY KEY ("device_id")
);

-- AddForeignKey
ALTER TABLE "device_facts" ADD CONSTRAINT "device_facts_device_id_fkey" FOREIGN KEY ("device_id") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE;
