import "server-only";
import { randomUUID } from "node:crypto";
import { logger } from "@/server/infrastructure/logger/logger";
import { commandKeyCertificate } from "@/server/infrastructure/mqtt/command-signing";
import { COMMAND_KEY_ID_PREFIX } from "@/lib/command-signing";
import {
  AGENT_CAPABILITY_SIGNED_COMMANDS,
  PROTOCOL_VERSION,
  topics,
  type CommandKeyReport,
} from "@/lib/protocol";

/**
 * Delivers the command-signing certificate to agents, the way tls-pins.ts
 * delivers pins: the worker compares the key id an agent reports (on-connect
 * status and heartbeats) with the configured one and sends update_command_key
 * when they differ. The certificate is signed by the release key, so the
 * agent checks it itself; sending it to the wrong place grants nothing.
 * After installing a new key the agent re-announces its status, and the
 * on-connect pushes it refused before (groups, pins) go out again.
 */

const log = logger.child({ module: "command-key" });

/** Heartbeats resend the same certificate to a device this often at most. */
const RESEND_MS = 60_000;
const lastSent = new Map<string, number>();

/** Whether an agent with this report needs the configured certificate. */
export function needsCommandKey(
  report: CommandKeyReport | undefined,
  capabilities: string[] | undefined,
  desiredKeyId: string,
): boolean {
  const capable = report !== undefined || (capabilities ?? []).includes(AGENT_CAPABILITY_SIGNED_COMMANDS);
  return capable && report?.key_id !== desiredKeyId;
}

/**
 * Sends the certificate if the agent lacks it. `onConnect` skips the resend
 * throttle: that status is the moment a fresh agent needs it.
 */
export async function pushCommandKeyIfNeeded(
  deviceId: string,
  report: CommandKeyReport | undefined,
  capabilities: string[] | undefined,
  { onConnect }: { onConnect: boolean },
): Promise<boolean> {
  const desired = commandKeyCertificate();
  if (!desired || !needsCommandKey(report, capabilities, desired.keyId)) return false;
  const now = Date.now();
  // Keyed by the certificate too, so a rotated key goes out on the next
  // heartbeat instead of waiting out the throttle of the previous one.
  const slot = `${deviceId}\n${desired.keyId}`;
  if (!onConnect && now - (lastSent.get(slot) ?? 0) < RESEND_MS) return false;
  lastSent.set(slot, now);
  if (lastSent.size > 50_000) lastSent.clear();
  try {
    const { publishCommand } = await import("@/server/infrastructure/mqtt/publisher");
    await publishCommand(topics.command(deviceId), {
      v: PROTOCOL_VERSION,
      id: `${COMMAND_KEY_ID_PREFIX}${randomUUID()}`,
      type: "update_command_key",
      issued_at: new Date(now).toISOString(),
      expires_at: new Date(now + 60_000).toISOString(),
      command_key: desired.cert,
    });
    log.info("command-signing certificate sent", {
      deviceId,
      keyId: desired.keyId,
      serial: desired.serial,
      agentKeyId: report?.key_id ?? null,
    });
    return true;
  } catch (err) {
    log.warn("could not send command-signing certificate", { deviceId, error: String(err) });
    return false;
  }
}
