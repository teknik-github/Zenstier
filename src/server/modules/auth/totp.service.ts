import "server-only";
import bcrypt from "bcryptjs";
import QRCode from "qrcode";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { open, seal } from "@/server/infrastructure/crypto/secret-box";
import { consumeRateLimit } from "@/server/infrastructure/ratelimit/ratelimit";
import { verifyPassword } from "./password";
import {
  generateBackupCodes,
  generateSecret,
  matchStep,
  otpauthUri,
} from "./totp";

const log = logger.child({ module: "totp" });

export class TotpError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TotpError";
  }
}

/**
 * TOTP secrets are sealed at rest with secret-box (AES-256-GCM, key derived
 * from AUTH_SECRET): unlike a password, the server needs the secret itself
 * to check a code, so it cannot be hashed. Rows written before sealing hold
 * the base32 secret in clear; base32 never contains ":", so the "v1:" prefix
 * tells the two apart. A clear secret is re-sealed the first time it is used
 * (acceptTotp), or all at once with `pnpm totp:seal`.
 */
const SECRET_PURPOSE = "totp-secret";

export function isSealedTotpSecret(stored: string): boolean {
  return stored.startsWith("v1:");
}

export function sealTotpSecret(secret: string): string {
  return seal(secret, SECRET_PURPOSE);
}

/**
 * The base32 secret, or null when a sealed value cannot be opened (AUTH_SECRET
 * was rotated, or the row was tampered with): the account then signs in with
 * a recovery code and enrols again.
 */
export function openTotpSecret(stored: string): string | null {
  if (!isSealedTotpSecret(stored)) return stored;
  try {
    return open(stored, SECRET_PURPOSE);
  } catch {
    log.error("a TOTP secret could not be opened (was AUTH_SECRET rotated?)");
    return null;
  }
}

export interface TotpSetup {
  secret: string;
  otpauthUri: string;
  qrSvg: string;
}

/**
 * Starts enrolment.
 *
 * The secret is stored immediately but `totpEnabled` stays false until a code
 * is confirmed — otherwise a mis-scanned QR would lock the account out.
 */
export async function beginTotpSetup(
  userId: string,
  email: string,
): Promise<TotpSetup> {
  const user = await prisma.user.findUniqueOrThrow({ where: { id: userId } });
  if (user.totpEnabled) {
    throw new TotpError("Two-factor authentication is already enabled");
  }

  const secret = generateSecret();
  await prisma.user.update({
    where: { id: userId },
    data: { totpSecret: sealTotpSecret(secret) },
  });

  const uri = otpauthUri(secret, email);
  const qrSvg = await QRCode.toString(uri, {
    type: "svg",
    margin: 1,
    width: 200,
    errorCorrectionLevel: "M",
  });

  return { secret, otpauthUri: uri, qrSvg };
}

/** Confirms enrolment and returns the recovery codes, shown exactly once. */
export async function confirmTotpSetup(
  userId: string,
  code: string,
): Promise<string[]> {
  const user = await prisma.user.findUniqueOrThrow({ where: { id: userId } });
  if (user.totpEnabled) {
    throw new TotpError("Two-factor authentication is already enabled");
  }
  if (!user.totpSecret) {
    throw new TotpError("Start the setup again — no pending secret was found");
  }
  const secret = openTotpSecret(user.totpSecret);
  if (!secret) {
    throw new TotpError("Start the setup again — the pending secret could not be read");
  }
  const step = matchStep(secret, code);
  if (step === null) {
    throw new TotpError("That code is not valid. Check your device's clock.");
  }

  const codes = generateBackupCodes();
  const hashed = await Promise.all(codes.map((c) => bcrypt.hash(c, 10)));

  // The confirming code is spent: it cannot then also sign someone in.
  await prisma.user.update({
    where: { id: userId },
    data: {
      totpEnabled: true,
      totpBackupCodes: hashed,
      totpLastStep: step,
      ...(isSealedTotpSecret(user.totpSecret) ? {} : { totpSecret: sealTotpSecret(secret) }),
    },
  });
  await prisma.auditLog.create({
    data: {
      userId,
      action: AuditAction.USER_2FA_ENABLED,
      targetType: "user",
      targetId: userId,
    },
  });

  log.info("2fa enabled", { userId });
  return codes;
}

/** Attempts at turning 2FA off, per account, per 15 minutes. */
const DISABLE_LIMIT = 5;
const DISABLE_WINDOW_MS = 15 * 60_000;

/**
 * Disabling needs the account password (when it has one; SSO-only accounts
 * have none) AND a second-factor code, so a hijacked session cannot strip the
 * factor. A recovery code counts, for someone who lost the device. Every
 * attempt is charged before anything is checked, and the limit fails closed,
 * so neither the password nor the code can be brute-forced here.
 */
export async function disableTotp(
  userId: string,
  input: { code: string; password?: string },
) {
  const user = await prisma.user.findUniqueOrThrow({ where: { id: userId } });
  if (!user.totpEnabled || !user.totpSecret) {
    throw new TotpError("Two-factor authentication is not enabled");
  }
  if ((await consumeRateLimit(`totp-disable:${userId}`, DISABLE_LIMIT, DISABLE_WINDOW_MS)) > 0) {
    log.warn("2fa disable rate-limited", { userId });
    throw new TotpError("Too many attempts. Try again in 15 minutes.");
  }
  if (user.passwordHash && !(await verifyPassword(input.password ?? "", user.passwordHash))) {
    throw new TotpError("That password or code is not valid");
  }
  if (!(await verifySecondFactor(userId, input.code))) {
    throw new TotpError("That password or code is not valid");
  }

  await prisma.user.update({
    where: { id: userId },
    data: { totpEnabled: false, totpSecret: null, totpBackupCodes: [], totpLastStep: null },
  });
  await prisma.auditLog.create({
    data: {
      userId,
      action: AuditAction.USER_2FA_DISABLED,
      targetType: "user",
      targetId: userId,
    },
  });
  log.warn("2fa disabled", { userId });
}

/**
 * Accepts an authenticator code once: only a time step strictly newer than
 * the last one accepted for this account, claimed with a conditional update
 * so two parallel requests carrying the same code cannot both pass.
 *
 * `stored` is the column value (sealed, or clear from before sealing); the
 * update is conditional on it, and a clear secret is sealed in the same
 * statement.
 */
async function acceptTotp(userId: string, stored: string, submitted: string): Promise<boolean> {
  const secret = openTotpSecret(stored);
  if (!secret) return false;
  const step = matchStep(secret, submitted);
  if (step === null) return false;
  const { count } = await prisma.user.updateMany({
    where: {
      id: userId,
      totpEnabled: true,
      totpSecret: stored,
      OR: [{ totpLastStep: null }, { totpLastStep: { lt: step } }],
    },
    data: {
      totpLastStep: step,
      ...(isSealedTotpSecret(stored) ? {} : { totpSecret: sealTotpSecret(secret) }),
    },
  });
  if (count !== 1) log.warn("2fa code replayed or superseded", { userId });
  return count === 1;
}

/**
 * Verifies a TOTP code or a recovery code.
 *
 * A TOTP code works once (see acceptTotp). A recovery code is consumed on
 * use: leaving it valid would turn a written-down list into a set of
 * permanent passwords. The removal is a single conditional statement, so the
 * same code used twice at once succeeds once, and two different codes used at
 * once cannot write back each other's.
 */
export async function verifySecondFactor(
  userId: string,
  submitted: string,
): Promise<boolean> {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { totpSecret: true, totpEnabled: true, totpBackupCodes: true },
  });
  if (!user?.totpEnabled || !user.totpSecret) return true; // not enrolled

  const cleaned = submitted.trim();
  if (/^\d{3}\s?\d{3}$/.test(cleaned)) return acceptTotp(userId, user.totpSecret, cleaned);

  const normalised = cleaned.toUpperCase();
  for (const hash of user.totpBackupCodes) {
    if (await bcrypt.compare(normalised, hash)) {
      const removed = await prisma.$executeRaw`
        UPDATE "users"
           SET "totp_backup_codes" = array_remove("totp_backup_codes", ${hash}),
               "updated_at" = now()
         WHERE "id" = ${userId} AND ${hash} = ANY("totp_backup_codes")`;
      if (removed !== 1) {
        log.warn("2fa recovery code already used", { userId });
        return false;
      }
      const remaining = user.totpBackupCodes.length - 1;
      await prisma.auditLog.create({
        data: {
          userId,
          action: AuditAction.USER_2FA_RECOVERY_USED,
          targetType: "user",
          targetId: userId,
          metadata: { remaining },
        },
      });
      log.warn("2fa recovery code used", { userId, remaining });
      return true;
    }
  }
  return false;
}

export type FreshTotpResult = "ok" | "invalid" | "not_enrolled";

/**
 * Step-up check for an action taken outside the dashboard session (Telegram
 * approvals and runs): an authenticator code only, never a recovery code,
 * and, unlike verifySecondFactor, an account without 2FA does not pass.
 * Spends the code exactly like a login does.
 */
export async function verifyFreshTotp(userId: string, submitted: string): Promise<FreshTotpResult> {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { totpSecret: true, totpEnabled: true },
  });
  if (!user?.totpEnabled || !user.totpSecret) return "not_enrolled";
  return (await acceptTotp(userId, user.totpSecret, submitted)) ? "ok" : "invalid";
}

/** Whether the account has a confirmed second factor. */
export async function hasTotp(userId: string): Promise<boolean> {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { totpSecret: true, totpEnabled: true },
  });
  return Boolean(user?.totpEnabled && user.totpSecret);
}

export async function totpStatus(userId: string) {
  const user = await prisma.user.findUniqueOrThrow({
    where: { id: userId },
    select: { totpEnabled: true, totpBackupCodes: true, passwordHash: true },
  });
  return {
    enabled: user.totpEnabled,
    backupCodesRemaining: user.totpBackupCodes.length,
    hasPassword: Boolean(user.passwordHash),
  };
}

/**
 * Seals every TOTP secret still stored in clear. Idempotent, and each row is
 * updated only if it still holds the value read, so it is safe beside a live
 * dashboard. Needs AUTH_SECRET, hence a script and not an SQL migration.
 */
export async function sealLegacyTotpSecrets(): Promise<{ sealed: number; skipped: number }> {
  const rows = await prisma.user.findMany({
    where: { totpSecret: { not: null }, NOT: { totpSecret: { startsWith: "v1:" } } },
    select: { id: true, totpSecret: true },
  });
  let sealed = 0;
  for (const row of rows) {
    const { count } = await prisma.user.updateMany({
      where: { id: row.id, totpSecret: row.totpSecret },
      data: { totpSecret: sealTotpSecret(row.totpSecret!) },
    });
    sealed += count;
  }
  return { sealed, skipped: rows.length - sealed };
}
