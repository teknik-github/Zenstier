-- TOTP replay protection: the time step of the last accepted code. Only a
-- strictly newer step is accepted, so each code works once.
ALTER TABLE "users" ADD COLUMN "totp_last_step" INTEGER;
