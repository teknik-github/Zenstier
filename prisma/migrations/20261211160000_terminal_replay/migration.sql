-- AlterEnum
ALTER TYPE "AuditAction" ADD VALUE 'TERMINAL_REPLAYED';

-- AlterTable
-- Added without a default first, then given one: a single
-- `ADD COLUMN ... DEFAULT CURRENT_TIMESTAMP` would stamp every existing frame
-- with the migration time, and the player would read that as "all output at
-- once" instead of "no timing recorded" (NULL), which it spaces evenly.
ALTER TABLE "terminal_output" ADD COLUMN     "at" TIMESTAMP(3);
ALTER TABLE "terminal_output" ALTER COLUMN "at" SET DEFAULT CURRENT_TIMESTAMP;
