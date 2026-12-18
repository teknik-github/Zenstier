import "server-only";
import bcrypt from "bcryptjs";
import QRCode from "qrcode";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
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
    data: { totpSecret: secret },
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
  const step = matchStep(user.totpSecret, code);
  if (step === null) {
    throw new TotpError("That code is not valid. Check your device's clock.");
  }

  const codes = generateBackupCodes();
  const hashed = await Promise.all(codes.map((c) => bcrypt.hash(c, 10)));

  // The confirming code is spent: it cannot then also sign someone in.
  await prisma.user.update({
    where: { id: userId },
    data: { totpEnabled: true, totpBackupCodes: hashed, totpLastStep: step },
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

/** Disabling requires a current code, so a hijacked session cannot strip it. */
export async function disableTotp(userId: string, code: string) {
  const user = await prisma.user.findUniqueOrThrow({ where: { id: userId } });
  if (!user.totpEnabled || !user.totpSecret) {
    throw new TotpError("Two-factor authentication is not enabled");
  }
  if (!(await verifySecondFactor(userId, code))) {
    throw new TotpError("That code is not valid");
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
 */
async function acceptTotp(userId: string, secret: string, submitted: string): Promise<boolean> {
  const step = matchStep(secret, submitted);
  if (step === null) return false;
  const { count } = await prisma.user.updateMany({
    where: {
      id: userId,
      totpEnabled: true,
      totpSecret: secret,
      OR: [{ totpLastStep: null }, { totpLastStep: { lt: step } }],
    },
    data: { totpLastStep: step },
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
    select: { totpEnabled: true, totpBackupCodes: true },
  });
  return {
    enabled: user.totpEnabled,
    backupCodesRemaining: user.totpBackupCodes.length,
  };
}
