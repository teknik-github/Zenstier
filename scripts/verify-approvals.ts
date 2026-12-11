/**
 * Four-eyes approval and command allowlist suite.
 *
 * Calls the service layer directly, as rbac:verify does, so it proves the
 * server enforces the gate rather than the UI. Uses offline throwaway devices:
 * an approved command then fails at the online check, before anything is
 * published to the broker, which is enough to prove the whole decision path.
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { hashPassword } from "../src/server/modules/auth/password";
import { createTeam, updateRole } from "../src/server/modules/teams/team.service";
import { dispatchCommand } from "../src/server/modules/commands/command.service";
import {
  approveRequest,
  assertSchedulable,
  cancelRequest,
  expireApprovalRequests,
  rejectRequest,
  updateApprovalPolicy,
} from "../src/server/modules/approvals/approval.service";

let passed = 0;
let failed = 0;

function ok(name: string) {
  passed++;
  console.log(`  ✓ ${name}`);
}
function bad(name: string, detail: string) {
  failed++;
  console.log(`  ✗ ${name} — ${detail}`);
}
function expect(name: string, condition: boolean, detail = "") {
  if (condition) ok(name);
  else bad(name, detail || "condition was false");
}

/** Asserts the call is rejected. A success here is a security failure. */
async function mustReject(name: string, fn: () => Promise<unknown>) {
  try {
    await fn();
    bad(name, "the operation was ALLOWED");
  } catch (err) {
    ok(`${name} — rejected: ${(err as Error).message}`);
  }
}

async function main() {
  const suffix = Date.now();
  const mkUser = async (tag: string) =>
    prisma.user.create({
      data: {
        email: `approvals-${tag}-${suffix}@test.local`,
        name: `Approvals ${tag}`,
        passwordHash: await hashPassword("not-a-real-password"),
      },
    });
  const owner = await mkUser("owner");
  const operator = await mkUser("operator");
  const outsider = await mkUser("outsider");

  const team = await createTeam(owner.id, `Approvals Test ${suffix}`);
  const roles = await prisma.role.findMany({ where: { teamId: team.id } });
  const roleBy = (name: string) => roles.find((r) => r.name === name)!;
  await prisma.teamMember.create({
    data: { teamId: team.id, userId: operator.id, roleId: roleBy("Operator").id },
  });
  const otherTeam = await createTeam(outsider.id, `Approvals Outsider ${suffix}`);

  const devices = await Promise.all(
    [1, 2, 3].map((i) =>
      prisma.device.create({
        data: {
          userId: owner.id,
          teamId: team.id,
          deviceId: `approvals-${suffix}-${i}`,
          name: `approvals-dev-${i}`,
          status: "OFFLINE",
        },
      }),
    ),
  );
  const deviceIds = devices.map((d) => d.deviceId);
  const input = (command: string, ids = deviceIds) => ({
    command,
    deviceIds: ids,
    groupId: null,
    timeoutMs: 60_000,
    useBroadcastTopic: false,
  });

  console.log("\nSeeded roles:");
  expect(
    "Owner and Admin hold command:approve, Operator does not",
    roleBy("Owner").permissions.includes("command:approve") &&
      roleBy("Admin").permissions.includes("command:approve") &&
      !roleBy("Operator").permissions.includes("command:approve"),
  );

  console.log("\nPolicy OFF:");
  await mustReject("dispatch reaches the online check (nothing held)", () =>
    dispatchCommand(operator.id, team.id, input("uptime")),
  );
  expect(
    "no request recorded",
    (await prisma.commandApprovalRequest.count({ where: { teamId: team.id } })) === 0,
  );

  console.log("\nPolicy CONDITIONAL (pattern rm -rf *, more than 2 devices):");
  await updateApprovalPolicy(owner.id, team.id, {
    mode: "CONDITIONAL",
    patterns: ["rm -rf *"],
    deviceThreshold: 2,
    ttlMinutes: 60,
  });
  await mustReject("harmless command on 1 device is not held", () =>
    dispatchCommand(operator.id, team.id, input("uptime", deviceIds.slice(0, 1))),
  );
  const risky = await dispatchCommand(
    operator.id,
    team.id,
    input("rm -rf /tmp/x", deviceIds.slice(0, 1)),
    { reason: "cleanup" },
  );
  expect(
    "risky command is held, nothing dispatched",
    !!risky.approval && risky.dispatched.length === 0 && risky.batchId === "",
  );
  const wide = await dispatchCommand(operator.id, team.id, input("uptime"));
  expect("3 devices over threshold 2 is held", !!wide.approval);

  console.log("\nDecisions:");
  await mustReject("requester cannot approve their own request", () =>
    approveRequest(operator.id, team.id, risky.approval!.requestId),
  );
  await mustReject("an outsider's team id does not find the request", () =>
    approveRequest(outsider.id, otherTeam.id, risky.approval!.requestId),
  );
  await mustReject("approval dispatches as requester (fails: devices offline)", () =>
    approveRequest(owner.id, team.id, risky.approval!.requestId, "ok"),
  );
  const approved = await prisma.commandApprovalRequest.findUniqueOrThrow({
    where: { id: risky.approval!.requestId },
  });
  expect(
    "request recorded as FAILED with approver and error",
    approved.status === "FAILED" &&
      approved.decidedById === owner.id &&
      !!approved.error,
    `${approved.status} / ${approved.error}`,
  );
  await mustReject("an approved request cannot be approved again", () =>
    approveRequest(owner.id, team.id, risky.approval!.requestId),
  );

  await mustReject("requester cannot reject their own request", () =>
    rejectRequest(operator.id, team.id, wide.approval!.requestId),
  );
  await rejectRequest(owner.id, team.id, wide.approval!.requestId, "no");
  await mustReject("a rejected request cannot be approved", () =>
    approveRequest(owner.id, team.id, wide.approval!.requestId),
  );

  const toCancel = await dispatchCommand(operator.id, team.id, input("rm -rf /a", deviceIds.slice(0, 1)));
  await mustReject("only the requester can cancel", () =>
    cancelRequest(owner.id, team.id, toCancel.approval!.requestId),
  );
  await cancelRequest(operator.id, team.id, toCancel.approval!.requestId);
  ok("requester cancelled their own request");

  console.log("\nExpiry:");
  const toExpire = await dispatchCommand(operator.id, team.id, input("rm -rf /b", deviceIds.slice(0, 1)));
  await prisma.commandApprovalRequest.update({
    where: { id: toExpire.approval!.requestId },
    data: { expiresAt: new Date(Date.now() - 1000) },
  });
  await mustReject("an overdue request cannot be approved", () =>
    approveRequest(owner.id, team.id, toExpire.approval!.requestId),
  );
  const expiredRow = await prisma.commandApprovalRequest.findUniqueOrThrow({
    where: { id: toExpire.approval!.requestId },
  });
  expect("overdue request is marked EXPIRED", expiredRow.status === "EXPIRED");
  await expireApprovalRequests();
  ok("expiry sweep runs");

  console.log("\nSchedules:");
  await mustReject("a non-approver cannot schedule a held command", () =>
    assertSchedulable(operator.id, team.id, false, "rm -rf /c", { deviceIds: deviceIds.slice(0, 1) }),
  );
  await assertSchedulable(operator.id, team.id, false, "uptime", { deviceIds: deviceIds.slice(0, 1) });
  ok("a non-approver can schedule a command that would not be held");

  console.log("\nPolicy ALL:");
  await updateApprovalPolicy(owner.id, team.id, {
    mode: "ALL",
    patterns: [],
    deviceThreshold: null,
    ttlMinutes: 60,
  });
  const any = await dispatchCommand(owner.id, team.id, input("uptime", deviceIds.slice(0, 1)));
  expect("even the Owner's harmless command is held", !!any.approval);
  await mustReject("and the Owner cannot approve it themselves", () =>
    approveRequest(owner.id, team.id, any.approval!.requestId),
  );

  console.log("\nRole allowlist:");
  await updateApprovalPolicy(owner.id, team.id, {
    mode: "OFF",
    patterns: [],
    deviceThreshold: null,
    ttlMinutes: 60,
  });
  await updateRole(owner.id, 100, team.id, roleBy("Operator").id, {
    commandAllowlist: ["uptime", "systemctl status *"],
  });
  await mustReject("a command outside the allowlist", () =>
    dispatchCommand(operator.id, team.id, input("reboot")),
  );
  await mustReject("chaining past an allowlisted prefix", () =>
    dispatchCommand(operator.id, team.id, input("systemctl status x; reboot")),
  );
  try {
    await dispatchCommand(operator.id, team.id, input("systemctl status nginx"));
    bad("allowlisted command passes the allowlist", "unexpectedly dispatched");
  } catch (err) {
    const message = (err as Error).message;
    expect(
      "allowlisted command passes the allowlist (then stops at offline)",
      message.includes("offline"),
      message,
    );
  }
  await mustReject("API-style call as the same user is bound too", () =>
    dispatchCommand(operator.id, team.id, input("reboot"), { apiTokenId: "fake" }),
  );
  await mustReject("an outsider's dispatch into the team (not a member)", () =>
    dispatchCommand(outsider.id, team.id, input("uptime")),
  );

  console.log("\nAudit trail:");
  const APPROVAL_ACTIONS = [
    "COMMAND_APPROVAL_REQUESTED",
    "COMMAND_APPROVAL_APPROVED",
    "COMMAND_APPROVAL_REJECTED",
    "COMMAND_APPROVAL_EXPIRED",
    "COMMAND_APPROVAL_CANCELLED",
  ] as const;
  const actions = await prisma.auditLog.findMany({
    where: { teamId: team.id, action: { in: [...APPROVAL_ACTIONS] } },
    select: { action: true },
  });
  const seen = new Set<string>(actions.map((a) => a.action));
  for (const a of APPROVAL_ACTIONS) expect(`audit has ${a}`, seen.has(a));

  // Cleanup
  await prisma.team.deleteMany({ where: { id: { in: [team.id, otherTeam.id] } } });
  await prisma.user.deleteMany({
    where: { id: { in: [owner.id, operator.id, outsider.id] } },
  });

  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await prisma.$disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
