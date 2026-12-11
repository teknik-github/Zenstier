import "server-only";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";

/**
 * "Sign out everywhere" for JWT sessions.
 *
 * A JWT cannot be recalled, so each one carries the user's sessionVersion at
 * the time it was issued, and the jwt callback in src/auth.ts refuses it once
 * the stored value has moved on. Bumping the counter therefore ends every
 * session at its next request, the current one included.
 */

/** Null when the user no longer exists. */
export async function currentSessionVersion(userId: string): Promise<number | null> {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { sessionVersion: true },
  });
  return user?.sessionVersion ?? null;
}

export async function revokeAllSessions(userId: string, ip: string | null): Promise<void> {
  await prisma.$transaction([
    prisma.user.update({
      where: { id: userId },
      data: { sessionVersion: { increment: 1 } },
    }),
    prisma.auditLog.create({
      data: {
        userId,
        action: AuditAction.USER_SESSIONS_REVOKED,
        targetType: "user",
        targetId: userId,
        ipAddress: ip,
      },
    }),
  ]);
}
