import "server-only";
import { randomBytes } from "node:crypto";
import { DeviceStatus } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  dispatchCommand,
  type DispatchOrigin,
} from "@/server/modules/commands/command.service";
import type { HeldForApproval } from "@/server/modules/approvals/approval.gate";
import { requestFacts } from "@/server/modules/devices/facts.service";
import {
  buildFirewallScript,
  isManagedFileOp,
  isUfwOp,
  managedFromReport,
  timeoutFor,
  type FirewallOp,
} from "@/lib/firewall";
import type { Fail2banFacts, FirewallFacts } from "@/lib/protocol";
import { fail2banFrom, firewallFrom } from "./firewall-facts";

export { fail2banFrom, firewallFrom };

const log = logger.child({ module: "firewall" });

export class FirewallError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FirewallError";
  }
}

export interface FirewallTarget {
  /** Public device ids. Ignored when a group is given. */
  deviceIds?: string[];
  groupId?: string | null;
}

export interface FirewallOutcome {
  description: string;
  /** Set when the change was applied with automatic rollback. */
  rollbackId?: string;
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
  /** Batches the approval policy held instead of dispatching. */
  approvals: HeldForApproval[];
}

/**
 * Why `op` cannot run on a device, judged from its last inventory, or null.
 * The scripts check again on the host; this only spares a run that is
 * certain to fail, and keeps a firewall managed by something else alone.
 */
export function precondition(
  op: FirewallOp,
  firewall: FirewallFacts | null,
  fail2ban: Fail2banFacts | null,
): string | null {
  if (isUfwOp(op) && op.op !== "ufw_keep") {
    if (firewall && !firewall.ufw_installed) return "ufw is not installed";
    if (op.op === "ufw_enable" && firewall?.other_firewall) {
      return `the firewall is managed by ${firewall.other_firewall}; enabling ufw as well would conflict`;
    }
  }
  if (op.op.startsWith("f2b_")) {
    if (fail2ban && !fail2ban.installed) return "fail2ban is not installed";
    if ((op.op === "f2b_ban" || op.op === "f2b_unban") && fail2ban && !fail2ban.running) {
      return "fail2ban is not running";
    }
    if (op.op === "f2b_ban" && fail2ban && !fail2ban.jails.some((j) => j.name === op.jail)) {
      return `no running jail named ${op.jail}`;
    }
    if (isManagedFileOp(op) && !fail2ban) {
      return "no fail2ban inventory yet; refresh the inventory first";
    }
  }
  if (op.op === "install") {
    if (op.package === "ufw" && firewall?.ufw_installed) return "ufw is already installed";
    if (op.package === "fail2ban" && fail2ban?.installed) return "fail2ban is already installed";
  }
  return null;
}

/**
 * Applies one firewall or fail2ban change to a set of devices.
 *
 * Each device's script is built from the validated operation and, where it
 * needs one, the device's last inventory (the managed fail2ban file and its
 * hash, the package manager). Devices whose scripts come out identical share
 * a batch, and every batch goes through `dispatchCommand`, so the approval
 * policy, role allowlists, rate limits, history and audit trail all apply.
 * The batch is marked with the description, which is how the worker knows to
 * refresh the inventory when each command finishes.
 */
export async function dispatchFirewallChange(
  userId: string,
  teamId: string,
  op: FirewallOp,
  target: FirewallTarget,
  origin: Pick<DispatchOrigin, "reason" | "apiTokenId"> = {},
): Promise<FirewallOutcome> {
  if (target.groupId) {
    const group = await prisma.deviceGroup.findFirst({
      where: { id: target.groupId, teamId },
      select: { id: true },
    });
    if (!group) throw new FirewallError("Group not found in this team");
  } else if (!target.deviceIds?.length) {
    throw new FirewallError("Select at least one device or a group");
  }

  // Resolved within the team, so another team's device id does not match.
  const devices = await prisma.device.findMany({
    where: {
      teamId,
      ...(target.groupId ? { groupId: target.groupId } : { deviceId: { in: target.deviceIds } }),
    },
    select: {
      deviceId: true,
      status: true,
      facts: { select: { packageManager: true, firewall: true, fail2ban: true } },
    },
  });
  if (devices.length === 0) throw new FirewallError("No matching devices in this team");

  const rollbackId =
    "rollbackMinutes" in op && op.rollbackMinutes ? randomBytes(8).toString("hex") : undefined;

  const skipped: FirewallOutcome["skipped"] = [];
  const byScript = new Map<string, { description: string; deviceIds: string[] }>();
  for (const d of devices) {
    if (d.status !== DeviceStatus.ONLINE) {
      skipped.push({ deviceId: d.deviceId, reason: "offline" });
      continue;
    }
    const firewall = firewallFrom(d.facts?.firewall);
    const fail2ban = fail2banFrom(d.facts?.fail2ban);
    const reason = precondition(op, firewall, fail2ban);
    if (reason) {
      skipped.push({ deviceId: d.deviceId, reason });
      continue;
    }
    try {
      const built = buildFirewallScript(op, {
        rollbackId,
        packageManager: d.facts?.packageManager ?? null,
        managed: isManagedFileOp(op) ? managedFromReport(fail2ban?.managed ?? null) : undefined,
      });
      const entry = byScript.get(built.script) ?? { description: built.description, deviceIds: [] };
      entry.deviceIds.push(d.deviceId);
      byScript.set(built.script, entry);
    } catch (err) {
      skipped.push({
        deviceId: d.deviceId,
        reason: err instanceof Error ? err.message : "could not build the change",
      });
    }
  }

  if (byScript.size === 0) {
    const reasons = [...new Set(skipped.map((s) => s.reason))].join("; ");
    throw new FirewallError(`Nothing to change: ${reasons}`);
  }

  const outcome: FirewallOutcome = {
    description: [...byScript.values()][0]!.description,
    rollbackId,
    dispatched: [],
    skipped,
    approvals: [],
  };
  let firstError: Error | null = null;
  for (const [script, group] of byScript) {
    try {
      const result = await dispatchCommand(
        userId,
        teamId,
        {
          command: script,
          deviceIds: group.deviceIds,
          groupId: target.groupId ?? null,
          timeoutMs: timeoutFor(op),
          useBroadcastTopic: false,
        },
        { ...origin, firewall: group.description },
      );
      if (result.approval) outcome.approvals.push(result.approval);
      outcome.dispatched.push(...result.dispatched);
      outcome.skipped.push(...result.skipped);
    } catch (err) {
      // One batch failing (rate limit, allowlist) must not hide the others.
      firstError ??= err as Error;
      const reason = err instanceof Error ? err.message : "dispatch failed";
      for (const deviceId of group.deviceIds) outcome.skipped.push({ deviceId, reason });
    }
  }
  if (outcome.dispatched.length === 0 && outcome.approvals.length === 0 && firstError) {
    throw firstError;
  }

  log.info("firewall change dispatched", {
    op: op.op,
    batches: byScript.size,
    devices: outcome.dispatched.length,
    held: outcome.approvals.length,
    skipped: outcome.skipped.length,
  });
  return outcome;
}

/**
 * Called by the worker for every terminal command result. When the command
 * was a firewall change, asks the device for a fresh inventory so the
 * firewall tab, the compliance results and any pending rollback catch up.
 */
export async function refreshFactsAfterFirewall(publicDeviceId: string, commandId: string) {
  try {
    const command = await prisma.command.findUnique({
      where: { id: commandId },
      select: {
        batch: { select: { firewallOp: true } },
        device: { select: { id: true, deviceId: true } },
      },
    });
    if (!command?.batch?.firewallOp) return;
    if (command.device.deviceId !== publicDeviceId) return;
    await requestFacts(command.device);
    log.info("inventory requested after firewall change", { deviceId: publicDeviceId });
  } catch (err) {
    log.warn("could not request inventory after firewall change", {
      deviceId: publicDeviceId,
      error: String(err),
    });
  }
}

// ── Fleet overview ───────────────────────────────────────────────────────────

export async function listFirewallOverview(teamId: string) {
  const devices = await prisma.device.findMany({
    where: { teamId },
    orderBy: { name: "asc" },
    select: {
      deviceId: true,
      name: true,
      status: true,
      facts: { select: { firewall: true, fail2ban: true, collectedAt: true } },
    },
  });
  return devices.map((d) => ({
    deviceId: d.deviceId,
    name: d.name,
    online: d.status === DeviceStatus.ONLINE,
    collectedAt: d.facts?.collectedAt ?? null,
    firewall: firewallFrom(d.facts?.firewall),
    fail2ban: fail2banFrom(d.facts?.fail2ban),
  }));
}
