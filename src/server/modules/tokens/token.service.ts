import "server-only";
import { createHash, randomBytes } from "node:crypto";
import bcrypt from "bcryptjs";
import { AuditAction, TokenStatus, DeviceStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { dynsec, assertDynsecOk } from "@/server/infrastructure/mqtt/dynsec";
import { DEVICE_ROLE } from "@/server/infrastructure/mqtt/roles";
import { clearRetainedStatus } from "@/server/infrastructure/mqtt/publisher";
import { topics } from "@/lib/protocol";
import { evaluateIpAccess, type ClientAddress } from "@/lib/ip";
import {
  ipDenialMessage,
  parseAddressRestriction,
  recordIpDenial,
} from "@/server/modules/access/ip-policy";

const log = logger.child({ module: "tokens" });

const TOKEN_PREFIX = "zst_ent_";

/** URL-safe base64 without padding. */
function b64url(buf: Buffer): string {
  return buf.toString("base64url");
}

/**
 * Enrollment tokens are 256 bits of CSPRNG output, so a fast hash is correct:
 * they are not brute-forceable, and SHA-256 keeps the lookup O(1) and indexed.
 */
export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

/** Device ids appear as an MQTT topic level, so keep them alphanumeric. */
function generateDeviceId(): string {
  return `dev-${b64url(randomBytes(12)).replace(/[-_]/g, "").toLowerCase()}`;
}

export interface CreatedToken {
  tokenId: string;
  deviceId: string;
  /** Shown to the user exactly once. */
  plaintextToken: string;
}

/**
 * Creates a device slot plus its enrollment token, and pre-provisions a
 * DISABLED MQTT credential at the broker. The credential is only enabled when
 * an agent actually claims the token, so a leaked token that is never used
 * yields a credential that cannot connect.
 *
 * The password the broker gets here is thrown away at once: the real one is
 * generated at enrollment and set just before the credential is enabled, so
 * no usable MQTT password is ever stored anywhere (Redis, the database, logs)
 * while the token waits to be claimed.
 */
export async function createEnrollmentToken(
  userId: string,
  teamId: string,
  deviceName: string,
  label?: string,
  groupId?: string | null,
  options: {
    /** Addresses/CIDRs the agent may enroll from. Empty: anywhere. */
    allowedCidrs?: string | string[];
  } = {},
): Promise<CreatedToken> {
  // Parsed before anything is provisioned, so a typo costs nothing.
  const allowedCidrs = parseAddressRestriction(options.allowedCidrs, MAX_ENROLLMENT_CIDRS);
  const deviceId = generateDeviceId();
  const plaintextToken = `${TOKEN_PREFIX}${b64url(randomBytes(32))}`;
  const placeholderPassword = b64url(randomBytes(32));

  const device = await prisma.device.create({
    data: {
      userId,
      teamId,
      deviceId,
      name: deviceName,
      status: DeviceStatus.UNKNOWN,
      groupId: groupId ?? null,
    },
  });

  const token = await prisma.authToken.create({
    data: {
      userId,
      teamId,
      deviceId: device.id,
      tokenPrefix: plaintextToken.slice(0, TOKEN_PREFIX.length + 8),
      tokenHash: hashToken(plaintextToken),
      mqttUsername: deviceId,
      // Set to the real password's hash at enrollment. Not a bcrypt hash, so
      // it matches nothing until then.
      mqttPasswordHash: UNENROLLED_PASSWORD_HASH,
      status: TokenStatus.ACTIVE,
      label: label ?? null,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24),
      allowedCidrs,
    },
  });

  await provisionBrokerCredential(deviceId, placeholderPassword, groupId ?? null);

  await prisma.auditLog.create({
    data: {
      userId,
      teamId,
      action: AuditAction.TOKEN_CREATED,
      targetType: "device",
      targetId: device.id,
      metadata: {
        deviceId,
        label: label ?? null,
        ...(allowedCidrs.length ? { allowedCidrs } : {}),
      },
    },
  });

  log.info("enrollment token created", { deviceId, tokenId: token.id });
  return { tokenId: token.id, deviceId, plaintextToken };
}

/** `mqttPasswordHash` of a token that was never enrolled. */
const UNENROLLED_PASSWORD_HASH = "!unenrolled";

/**
 * Earlier versions kept the plaintext MQTT password in Redis under this key
 * until enrollment. Nothing writes it any more; enrollment and revocation
 * delete a leftover so it does not sit there until its TTL.
 */
async function dropLegacyPendingSecret(tokenId: string): Promise<void> {
  const { redis } = await import("@/server/infrastructure/events/bus");
  await redis().del(`zenstier:pending:${tokenId}`);
}

async function provisionBrokerCredential(
  deviceId: string,
  password: string,
  groupId: string | null,
) {
  const { broadcastGroupName } = await import(
    "@/server/infrastructure/mqtt/roles"
  );

  assertDynsecOk(
    await dynsec.send([
      {
        command: "createClient",
        username: deviceId,
        password,
        // Pinning the client id stops a stolen credential from being replayed
        // under a different identity to dodge ACLs.
        clientid: deviceId,
        roles: [{ rolename: DEVICE_ROLE, priority: 0 }],
        ...(groupId
          ? { groups: [{ groupname: broadcastGroupName(groupId), priority: 0 }] }
          : {}),
      },
    ]),
  );

  // Created disabled; enrollment enables it.
  assertDynsecOk(
    await dynsec.send([{ command: "disableClient", username: deviceId }]),
  );
}

export interface EnrollmentResult {
  deviceId: string;
  mqttUsername: string;
  mqttPassword: string;
  groupId: string | null;
}

export class EnrollmentError extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/** Per enrollment token. */
export const MAX_ENROLLMENT_CIDRS = 50;

/**
 * Exchanges a one-time enrollment token for live MQTT credentials.
 *
 * `address` is the enrolling agent's, from client-ip.ts. A token restricted
 * to some addresses is refused from anywhere else (and from an unverifiable
 * address) without being consumed, so the right machine can still use it.
 */
export async function consumeEnrollmentToken(
  plaintextToken: string,
  facts: {
    hostname?: string;
    osName?: string;
    osVersion?: string;
    kernel?: string;
    arch?: string;
    agentVersion?: string;
  },
  address: ClientAddress = { ip: null, trusted: false },
): Promise<EnrollmentResult> {
  const token = await prisma.authToken.findUnique({
    where: { tokenHash: hashToken(plaintextToken) },
    include: { device: true },
  });

  if (!token || !token.device) {
    throw new EnrollmentError("Unknown enrollment token", "invalid_token", 401);
  }
  if (token.status === TokenStatus.REVOKED) {
    throw new EnrollmentError("Token has been revoked", "revoked", 403);
  }
  if (token.status === TokenStatus.CONSUMED) {
    throw new EnrollmentError(
      "Token has already been used",
      "already_used",
      409,
    );
  }
  if (token.expiresAt && token.expiresAt < new Date()) {
    throw new EnrollmentError("Token has expired", "expired", 401);
  }

  if (token.allowedCidrs.length > 0) {
    const verdict = evaluateIpAccess(address, { allowlist: token.allowedCidrs });
    if (!verdict.allowed) {
      await recordIpDenial({
        teamId: token.teamId,
        userId: token.userId,
        address,
        reason: verdict.reason,
        scope: "enrollment",
        via: "enrollment",
        tokenId: token.id,
        tokenName: token.device.name,
      });
      throw new EnrollmentError(
        ipDenialMessage(address.ip, verdict.reason, "enrollment token"),
        "ip_not_allowed",
        403,
      );
    }
  }

  // A team default address list must be in force at the broker before the
  // credential is enabled, or the device would be unrestricted until the
  // next sync. Checked before the claim, so a retry can succeed.
  const { applyDevicePolicies, effectiveCidrs } = await import(
    "@/server/modules/devices/ip-policy"
  );
  const team = await prisma.team.findUniqueOrThrow({
    where: { id: token.teamId },
    select: { deviceAllowedCidrs: true },
  });
  if (effectiveCidrs(token.device, team).length > 0) {
    const pushed = await applyDevicePolicies([token.device.id]);
    if (!pushed.applied) {
      throw new EnrollmentError(
        "The device's address restriction could not be applied at the broker; try again shortly",
        "ip_policy_unavailable",
        503,
      );
    }
  }

  // The claim. Exactly one concurrent enrollment can move the token out of
  // ACTIVE; everyone else stops here, before a password is made or the broker is
  // touched. Everything after this point rolls the claim back on failure.
  const claimedAt = new Date();
  const claim = await prisma.authToken.updateMany({
    where: {
      id: token.id,
      status: TokenStatus.ACTIVE,
      OR: [{ expiresAt: null }, { expiresAt: { gt: claimedAt } }],
    },
    data: { status: TokenStatus.CONSUMED, consumedAt: claimedAt, lastUsedAt: claimedAt },
  });
  if (claim.count !== 1) {
    throw new EnrollmentError("Token has already been used", "already_used", 409);
  }
  // Only our own claim is undone: a revoke in the meantime stays a revoke.
  const unclaim = () =>
    prisma.authToken
      .updateMany({
        where: { id: token.id, status: TokenStatus.CONSUMED, consumedAt: claimedAt },
        data: { status: TokenStatus.ACTIVE, consumedAt: null },
      })
      .catch((err) => log.error("enrollment claim not rolled back", { tokenId: token.id, error: String(err) }));

  // Generated only now, by the one caller holding the claim, and handed
  // straight to the broker and the agent. Each attempt makes a new one, so a
  // failed attempt leaves nothing that works.
  const mqttPassword = b64url(randomBytes(32));

  // Set the password, then enable the pre-provisioned credential.
  try {
    assertDynsecOk(
      await dynsec.send([
        { command: "setClientPassword", username: token.mqttUsername, password: mqttPassword },
      ]),
    );
    assertDynsecOk(
      await dynsec.send([
        { command: "enableClient", username: token.mqttUsername },
      ]),
    );

    await prisma.$transaction([
      prisma.authToken.update({
        where: { id: token.id },
        data: { mqttPasswordHash: await bcrypt.hash(mqttPassword, 10) },
      }),
      prisma.device.update({
        where: { id: token.device.id },
        data: {
          hostname: facts.hostname ?? null,
          osName: facts.osName ?? null,
          osVersion: facts.osVersion ?? null,
          kernel: facts.kernel ?? null,
          arch: facts.arch ?? null,
          agentVersion: facts.agentVersion ?? null,
        },
      }),
      prisma.auditLog.create({
        data: {
          userId: token.userId,
          teamId: token.teamId,
          action: AuditAction.DEVICE_ENROLLED,
          targetType: "device",
          targetId: token.device.id,
          metadata: { deviceId: token.device.deviceId, ...facts },
        },
      }),
    ]);
  } catch (err) {
    // Nobody received the password: disable the credential again (it may
    // have been enabled before the failure) and release the claim, so the
    // same token can be retried. The next attempt sets a new password.
    await dynsec
      .send([{ command: "disableClient", username: token.mqttUsername }])
      .catch(() => undefined);
    await unclaim();
    log.warn("enrollment failed after claim; rolled back", { tokenId: token.id, error: String(err) });
    throw err;
  }

  await dropLegacyPendingSecret(token.id).catch(() => undefined);
  log.info("device enrolled", { deviceId: token.device.deviceId });

  return {
    deviceId: token.device.deviceId,
    mqttUsername: token.mqttUsername,
    mqttPassword,
    groupId: token.device.groupId,
  };
}

/**
 * Revokes a device's credentials.
 *
 * `deleteClient` both removes the account and kicks any live session, so access
 * ends within a second rather than at the agent's next reconnect.
 */
export async function revokeToken(
  userId: string,
  teamId: string,
  tokenId: string,
): Promise<void> {
  // Scoped by team: any member with device:revoke may revoke, not only the
  // person who created the token.
  const token = await prisma.authToken.findFirst({
    where: { id: tokenId, teamId },
    include: { device: true },
  });
  if (!token) throw new Error("Token not found");

  assertDynsecOk(
    await dynsec.send([
      { command: "deleteClient", username: token.mqttUsername },
    ]),
    { tolerate: ["not found"] },
  );

  await prisma.$transaction([
    prisma.authToken.update({
      where: { id: token.id },
      data: { status: TokenStatus.REVOKED, revokedAt: new Date() },
    }),
    ...(token.device
      ? [
          prisma.device.update({
            where: { id: token.device.id },
            data: { status: DeviceStatus.OFFLINE },
          }),
        ]
      : []),
    prisma.auditLog.create({
      data: {
        userId,
        teamId,
        action: AuditAction.TOKEN_REVOKED,
        targetType: "device",
        targetId: token.deviceId,
        metadata: { deviceId: token.device?.deviceId },
      },
    }),
  ]);

  // Evict the retained status so the device stops appearing in fleet snapshots.
  if (token.device) {
    await clearRetainedStatus(topics.status(token.device.deviceId)).catch(
      (err) => log.warn("could not clear retained status", { error: String(err) }),
    );
  }

  await dropLegacyPendingSecret(token.id).catch(() => undefined);
  log.info("token revoked", { tokenId, deviceId: token.device?.deviceId });
}
