/**
 * Four-eyes approval and command allowlist suite.
 *
 * Calls the service layer directly, as rbac:verify does, so it proves the
 * server enforces the gate rather than the UI. Uses offline throwaway devices:
 * an approved command then fails at the online check, before anything is
 * published to the broker, which is enough to prove the whole decision path.
 *
 * The same holds for terminals, file transfers and agent updates: requests
 * are held and decided, and an approved one stops at the offline device, so
 * nothing reaches the broker. Staged uploads are written to FILE_STORAGE_DIR
 * and removed again.
 */
import "dotenv/config";
import { existsSync } from "node:fs";
import { Readable } from "node:stream";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { hashPassword } from "../src/server/modules/auth/password";
import { createTeam, updateRole } from "../src/server/modules/teams/team.service";
import { dispatchCommand } from "../src/server/modules/commands/command.service";
import {
  approveRequest,
  assertSchedulable,
  cancelRequest,
  expireApprovalRequests,
  getApprovalPolicy,
  rejectRequest,
  updateApprovalPolicy,
} from "../src/server/modules/approvals/approval.service";
import { consumeTerminalGrant } from "../src/server/modules/approvals/approval.gate";
import type { ApprovalPolicy } from "../src/server/modules/approvals/policy";
import { openTerminal } from "../src/server/modules/terminal/terminal.service";
import { openDownload, startPull, startPush } from "../src/server/modules/transfers/transfer.service";
import { storagePath } from "../src/server/modules/transfers/storage";
import {
  availableUpdate,
  requestAgentUpdate,
} from "../src/server/modules/devices/agent-update.service";
import {
  createSchedule,
  runDueSchedules,
  setScheduleStatus,
} from "../src/server/modules/schedules/schedule.service";

/** A full policy: CONDITIONAL also holds terminals and pushes unless told otherwise. */
function P(p: Partial<ApprovalPolicy> & Pick<ApprovalPolicy, "mode">): ApprovalPolicy {
  return {
    patterns: [],
    deviceThreshold: null,
    ttlMinutes: 60,
    requireForTerminal: true,
    requireForFilePush: true,
    requireForAiProposals: true,
    ...p,
  };
}

/** Asserts the call is rejected with a message containing `fragment`. */
async function mustRejectWith(name: string, fragment: string, fn: () => Promise<unknown>) {
  try {
    await fn();
    bad(name, "the operation was ALLOWED");
  } catch (err) {
    const message = (err as Error).message;
    expect(`${name} — rejected: ${message}`, message.includes(fragment), `expected "${fragment}"`);
  }
}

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
  // The seeded Operator cannot open terminals or update agents; this test
  // team's can, so those paths reach the gate.
  await prisma.role.update({
    where: { id: roleBy("Operator").id },
    data: {
      permissions: [
        ...roleBy("Operator").permissions,
        "terminal:open",
        "device:update_agent",
      ],
    },
  });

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
  await updateApprovalPolicy(
    owner.id,
    team.id,
    P({ mode: "CONDITIONAL", patterns: ["rm -rf *"], deviceThreshold: 2 }),
  );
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

  console.log("\nShadow accounts (inviter rule, new-member cooldown):");
  {
    // An Admin (holds command:approve) the requester invited, as an insider
    // inviting an address they control would.
    const shadow = await mkUser("shadow");
    const fresh = await mkUser("fresh");
    const adminRole = roleBy("Admin");
    await prisma.teamMember.createMany({
      data: [
        { teamId: team.id, userId: shadow.id, roleId: adminRole.id, invitedById: operator.id, joinedAt: new Date(Date.now() - 30 * 86_400_000) },
        { teamId: team.id, userId: fresh.id, roleId: adminRole.id, invitedById: owner.id },
      ],
    });
    const held = await dispatchCommand(operator.id, team.id, input("rm -rf /shadow", deviceIds.slice(0, 1)));
    await mustRejectWith("the member the requester invited cannot approve, however long ago", "invited to this team by the requester", () =>
      approveRequest(shadow.id, team.id, held.approval!.requestId),
    );
    await mustRejectWith("a member who joined by invite just now cannot approve yet", "first", () =>
      approveRequest(fresh.id, team.id, held.approval!.requestId),
    );
    expect(
      "the request is still pending after both refusals",
      (await prisma.commandApprovalRequest.findUniqueOrThrow({ where: { id: held.approval!.requestId } })).status === "PENDING",
    );
    await rejectRequest(shadow.id, team.id, held.approval!.requestId, "rejecting carries nothing out");
    ok("rejecting is still allowed (it carries nothing out)");
    await prisma.teamMember.updateMany({
      where: { teamId: team.id, userId: fresh.id },
      data: { joinedAt: new Date(Date.now() - 3 * 86_400_000) },
    });
    const held2 = await dispatchCommand(operator.id, team.id, input("rm -rf /shadow2", deviceIds.slice(0, 1)));
    await mustRejectWith("after the cooldown an unrelated invitee approves (dispatch then fails offline)", "offline", () =>
      approveRequest(fresh.id, team.id, held2.approval!.requestId),
    );
    await prisma.teamMember.deleteMany({ where: { teamId: team.id, userId: { in: [shadow.id, fresh.id] } } });
    await prisma.user.deleteMany({ where: { id: { in: [shadow.id, fresh.id] } } });
  }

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

  console.log("\nSchedules go through four-eyes approval:");
  {
    const FAR = "0 0 1 1 *"; // never due on its own; runs are forced below
    const admin2 = await mkUser("sched-approver");
    await prisma.teamMember.create({ data: { teamId: team.id, userId: admin2.id, roleId: roleBy("Admin").id } });
    const one = { cron: FAR, deviceIds: deviceIds.slice(0, 1) };
    const row = (id: string) => prisma.schedule.findUniqueOrThrow({ where: { id } });
    const requestOf = (id: string) => prisma.commandApprovalRequest.findUniqueOrThrow({ where: { id } });
    const runNow = async (id: string) => {
      await prisma.schedule.update({ where: { id }, data: { nextRunAt: new Date(Date.now() - 1000) } });
      await runDueSchedules();
      return row(id);
    };

    await mustRejectWith("a schedule the role allowlist forbids is refused up front", "not allowed", async () => {
      await prisma.role.update({ where: { id: roleBy("Operator").id }, data: { commandAllowlist: ["uptime"] } });
      try {
        await assertSchedulable(operator.id, team.id, "rm -rf /c", {});
      } finally {
        await prisma.role.update({ where: { id: roleBy("Operator").id }, data: { commandAllowlist: [] } });
      }
    });

    const harmless = await createSchedule(operator.id, team.id, { ...one, name: "harmless", command: "uptime" });
    expect("a schedule the policy would not hold starts at once", harmless.status === "ACTIVE" && !harmless.approval);

    // The hole: an approver scheduling a held command used to skip the gate.
    const byApprover = await createSchedule(owner.id, team.id, { ...one, name: "risky by approver", command: "rm -rf /c" });
    expect(
      "an approver's own held command is NOT exempt: it waits for approval, paused",
      !!byApprover.approval && byApprover.status === "PAUSED" && byApprover.pendingApprovalId === byApprover.approval.requestId,
    );
    expect("the request is a SCHEDULE request", (await requestOf(byApprover.approval!.requestId)).kind === "SCHEDULE");
    await mustRejectWith("the creator cannot approve their own schedule", "your own", () =>
      approveRequest(owner.id, team.id, byApprover.approval!.requestId),
    );
    await mustRejectWith("a member without command:approve cannot approve it", "cannot decide", () =>
      approveRequest(operator.id, team.id, byApprover.approval!.requestId),
    );
    await approveRequest(admin2.id, team.id, byApprover.approval!.requestId);
    const approvedRow = await row(byApprover.id);
    expect(
      "another approver's decision activates it, recording who approved and for how many devices",
      approvedRow.status === "ACTIVE" && approvedRow.approvedById === admin2.id && approvedRow.approvedTargetCount === 1 && !!approvedRow.nextRunAt,
    );

    // Someone else resumes a schedule: it still runs as its creator, so the
    // creator may not approve the resume either.
    await setScheduleStatus(owner.id, team.id, byApprover.id, "PAUSED");
    const resumed = await setScheduleStatus(operator.id, team.id, byApprover.id, "ACTIVE");
    expect("resuming a held schedule asks for approval again", !!resumed.approval && (await row(byApprover.id)).status === "PAUSED");
    await mustRejectWith("the creator cannot approve someone else's resume of their schedule", "your own schedule", () =>
      approveRequest(owner.id, team.id, resumed.approval!.requestId),
    );
    await rejectRequest(admin2.id, team.id, resumed.approval!.requestId, "not now");
    const rejectedRow = await row(byApprover.id);
    expect(
      "a rejected request leaves it paused, with the reason, and no longer waiting",
      rejectedRow.status === "PAUSED" && rejectedRow.pendingApprovalId === null && /rejected/.test(rejectedRow.pausedReason ?? ""),
    );

    // Pausing while it waits abandons the wait: approving later does nothing.
    const again = await setScheduleStatus(operator.id, team.id, byApprover.id, "ACTIVE");
    await setScheduleStatus(operator.id, team.id, byApprover.id, "PAUSED");
    expect(
      "pausing it withdraws the request from the approvers' queue",
      (await requestOf(again.approval!.requestId)).status === "CANCELLED",
    );
    await mustReject("so it can no longer be approved", () =>
      approveRequest(admin2.id, team.id, again.approval!.requestId),
    );
    expect("and the schedule stays paused", (await row(byApprover.id)).status === "PAUSED");

    // Device threshold (2): a group schedule recomputes its count every run.
    const group = await prisma.deviceGroup.create({ data: { teamId: team.id, userId: owner.id, name: `sched-group-${suffix}` } });
    await prisma.device.updateMany({ where: { deviceId: { in: deviceIds.slice(0, 2) } }, data: { groupId: group.id } });
    const grp = await createSchedule(operator.id, team.id, { name: "group risky", command: "rm -rf /g", cron: FAR, groupId: group.id });
    await approveRequest(admin2.id, team.id, grp.approval!.requestId);
    expect("a group schedule is approved for the 2 devices it has", (await row(grp.id)).approvedTargetCount === 2);
    const groupHarmless = await createSchedule(operator.id, team.id, { name: "group uptime", command: "uptime", cron: FAR, groupId: group.id });
    expect("uptime on 2 devices (threshold 2) is not held", groupHarmless.status === "ACTIVE");
    await prisma.device.updateMany({ where: { deviceId: deviceIds[2]! }, data: { groupId: group.id } });
    const grown = await runNow(grp.id);
    expect(
      `when the group grows past what was approved the run pauses instead (${grown.pausedReason})`,
      grown.status === "PAUSED" && /more than the 2/.test(grown.pausedReason ?? "") && grown.runCount === 0,
    );
    const nowHeld = await runNow(groupHarmless.id);
    expect(
      "a schedule that grew past the device threshold without any approval pauses too",
      nowHeld.status === "PAUSED" && /need approval/.test(nowHeld.pausedReason ?? ""),
    );
    expect(
      "each pause is audited as SCHEDULE_PAUSED",
      (await prisma.auditLog.count({ where: { teamId: team.id, action: "SCHEDULE_PAUSED", targetId: { in: [grp.id, groupHarmless.id] } } })) === 2,
    );
    const reask = await setScheduleStatus(operator.id, team.id, grp.id, "ACTIVE");
    const extra = await prisma.device.create({
      data: { userId: owner.id, teamId: team.id, deviceId: `approvals-${suffix}-x`, name: "approvals-dev-x", status: "OFFLINE", groupId: group.id },
    });
    await mustRejectWith("a device joining between request and approval fails the approval", "joined its targets", () =>
      approveRequest(admin2.id, team.id, reask.approval!.requestId),
    );
    await prisma.device.delete({ where: { id: extra.id } });
    await prisma.device.updateMany({ where: { deviceId: { in: deviceIds } }, data: { groupId: null } });

    // The creator is re-checked at every run.
    const runner = await mkUser("sched-runner");
    const runnerRole = await prisma.role.create({
      data: { teamId: team.id, name: `Runner ${suffix}`, rank: 40, permissions: ["device:read", "command:execute"] },
    });
    await prisma.teamMember.create({ data: { teamId: team.id, userId: runner.id, roleId: runnerRole.id } });
    const mine = await createSchedule(runner.id, team.id, { ...one, name: "runner uptime", command: "uptime" });
    expect("the runner's harmless schedule is active", mine.status === "ACTIVE");
    const firstRun = await runNow(mine.id);
    expect("while the creator qualifies the run happens (fails: devices offline)", firstRun.status === "ACTIVE" && /failed/.test(firstRun.lastStatus ?? ""));
    await prisma.role.update({ where: { id: runnerRole.id }, data: { commandAllowlist: ["df -h"] } });
    const blocked = await runNow(mine.id);
    expect(
      `a role allowlist that no longer permits the command pauses it (${blocked.pausedReason})`,
      blocked.status === "PAUSED" && /allowlist/.test(blocked.pausedReason ?? ""),
    );
    await prisma.role.update({ where: { id: runnerRole.id }, data: { commandAllowlist: [] } });
    await setScheduleStatus(runner.id, team.id, mine.id, "ACTIVE");
    await prisma.teamMember.updateMany({ where: { teamId: team.id, userId: runner.id }, data: { roleId: roleBy("Viewer").id } });
    const demoted = await runNow(mine.id);
    expect(
      `a demoted creator's schedule pauses instead of running as them (${demoted.pausedReason})`,
      demoted.status === "PAUSED" && /can no longer run commands/.test(demoted.pausedReason ?? ""),
    );
    await mustRejectWith("and cannot be resumed while the creator lacks the permission", "cannot run", () =>
      setScheduleStatus(owner.id, team.id, mine.id, "ACTIVE"),
    );
    await prisma.teamMember.updateMany({ where: { teamId: team.id, userId: runner.id }, data: { roleId: runnerRole.id } });
    await setScheduleStatus(runner.id, team.id, mine.id, "ACTIVE");
    await prisma.teamMember.deleteMany({ where: { teamId: team.id, userId: runner.id } });
    const left = await runNow(mine.id);
    expect(
      "a creator who left the team: paused",
      left.status === "PAUSED" && /no longer a member/.test(left.pausedReason ?? ""),
    );

    // Patch schedules build their command at run time, so any policy holds them.
    const patch = await createSchedule(operator.id, team.id, { ...one, name: "patch", command: "Security updates", patchScope: "security" });
    expect("a patch schedule under any policy waits for approval", !!patch.approval && patch.status === "PAUSED");
    await cancelRequest(operator.id, team.id, patch.approval!.requestId);
    expect("cancelling it leaves it paused and not waiting", (await row(patch.id)).pendingApprovalId === null);

    await prisma.schedule.deleteMany({ where: { teamId: team.id } });
    await prisma.deviceGroup.delete({ where: { id: group.id } });
    await prisma.teamMember.deleteMany({ where: { teamId: team.id, userId: admin2.id } });
    await prisma.role.delete({ where: { id: runnerRole.id } });
    await prisma.user.deleteMany({ where: { id: { in: [admin2.id, runner.id] } } });
  }

  console.log("\nPolicy ALL:");
  await updateApprovalPolicy(owner.id, team.id, P({ mode: "ALL" }));
  const any = await dispatchCommand(owner.id, team.id, input("uptime", deviceIds.slice(0, 1)));
  expect("even the Owner's harmless command is held", !!any.approval);
  await mustReject("and the Owner cannot approve it themselves", () =>
    approveRequest(owner.id, team.id, any.approval!.requestId),
  );

  console.log("\nRole allowlist:");
  // A weakening, but nobody else can approve policy changes yet, so it applies.
  await updateApprovalPolicy(owner.id, team.id, P({ mode: "OFF" }));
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

  console.log("\nRestricted roles (allowlist set) and actions outside dispatchCommand:");
  const operatorActor = { userId: operator.id, teamId: team.id };
  const dev1 = deviceIds[0]!;
  const dev2 = deviceIds[1]!;
  const fileBody = (text = "hello from verify-approvals\n") =>
    Readable.from([Buffer.from(text)]);
  await mustRejectWith("a restricted role cannot open a terminal", "allowlist", () =>
    openTerminal(operatorActor, dev1, 80, 24),
  );
  await mustRejectWith("a restricted role cannot push a file", "allowlist", () =>
    startPush(operatorActor, {
      deviceId: dev1,
      remotePath: "/tmp/x",
      fileName: "x",
      body: fileBody(),
    }),
  );
  await mustRejectWith("a restricted role cannot pull a file", "allowlist", () =>
    startPull(operatorActor, { deviceId: dev1, remotePath: "/etc/shadow" }),
  );
  await mustRejectWith("a restricted role cannot download a file someone else pulled", "allowlist", () =>
    openDownload(operatorActor, "00000000-0000-4000-8000-000000000000"),
  );
  try {
    await requestAgentUpdate(operatorActor, dev1);
    ok("a restricted role may request an agent update (nothing to send here)");
  } catch (err) {
    const message = (err as Error).message;
    expect(
      "a restricted role may request an agent update (stops at a normal check)",
      !message.includes("allowlist"),
      message,
    );
  }
  await updateRole(owner.id, 100, team.id, roleBy("Operator").id, { commandAllowlist: [] });
  await mustRejectWith("without the allowlist the download gets past the role check", "not found", () =>
    openDownload(operatorActor, "00000000-0000-4000-8000-000000000000"),
  );

  console.log("\nTerminal under CONDITIONAL (terminals held):");
  await updateApprovalPolicy(
    owner.id,
    team.id,
    P({ mode: "CONDITIONAL", patterns: ["rm -rf *"] }),
  );
  const term = await openTerminal(operatorActor, dev1, 80, 24);
  const termHeld = "approval" in term ? term.approval : null;
  expect("opening a terminal is held, no session", !!termHeld);
  expect(
    "no terminal session was created",
    (await prisma.terminalSession.count({ where: { teamId: team.id } })) === 0,
  );
  const termAgain = await openTerminal(operatorActor, dev1, 80, 24);
  expect(
    "asking again returns the same waiting request",
    "approval" in termAgain && termAgain.approval.requestId === termHeld?.requestId,
  );
  await mustReject("requester cannot approve their own terminal request", () =>
    approveRequest(operator.id, team.id, termHeld!.requestId),
  );
  const termOutcome = await approveRequest(owner.id, team.id, termHeld!.requestId);
  const termRow = await prisma.commandApprovalRequest.findUniqueOrThrow({
    where: { id: termHeld!.requestId },
  });
  expect(
    "approval grants access without opening anything",
    termOutcome.kind === "TERMINAL" &&
      termOutcome.dispatched.length === 0 &&
      termRow.status === "APPROVED" &&
      !!termRow.grantExpiresAt &&
      termRow.grantUsedAt === null,
    `${termRow.status} ${termRow.grantExpiresAt?.toISOString()} ${termRow.grantUsedAt?.toISOString()}`,
  );
  expect(
    "the approver cannot spend the requester's grant",
    (await consumeTerminalGrant(owner.id, team.id, dev1)) === null,
  );
  expect(
    "the grant is bound to its device",
    (await consumeTerminalGrant(operator.id, team.id, dev2)) === null,
  );
  await mustRejectWith("an open on an offline device fails", "offline", () =>
    openTerminal(operatorActor, dev1, 80, 24),
  );
  expect(
    "and leaves the grant unspent",
    (
      await prisma.commandApprovalRequest.findUniqueOrThrow({
        where: { id: termHeld!.requestId },
      })
    ).grantUsedAt === null,
  );
  expect(
    "the requester's grant is spent once",
    (await consumeTerminalGrant(operator.id, team.id, dev1)) === termHeld!.requestId,
  );
  expect(
    "and never twice",
    (await consumeTerminalGrant(operator.id, team.id, dev1)) === null,
  );

  const term2 = await openTerminal(operatorActor, dev2, 80, 24);
  await updateRole(owner.id, 100, team.id, roleBy("Operator").id, {
    commandAllowlist: ["uptime"],
  });
  await mustRejectWith(
    "approval re-checks the requester: an allowlist added since blocks it",
    "allowlist",
    () => approveRequest(owner.id, team.id, "approval" in term2 ? term2.approval.requestId : ""),
  );
  await updateRole(owner.id, 100, team.id, roleBy("Operator").id, { commandAllowlist: [] });

  console.log("\nFile push under CONDITIONAL (pushes held):");
  const push = async () => {
    const res = await startPush(operatorActor, {
      deviceId: dev1,
      remotePath: "/tmp/",
      fileName: "verify.txt",
      mode: 0o644,
      body: fileBody(),
    });
    if (!("approval" in res)) throw new Error("push was not held");
    const row = await prisma.commandApprovalRequest.findUniqueOrThrow({
      where: { id: res.approval.requestId },
    });
    const key = (row.payload as { storageKey: string }).storageKey;
    return { id: row.id, row, file: storagePath(key) };
  };
  const p1 = await push();
  expect(
    "the push is held and its upload staged",
    p1.row.kind === "FILE_PUSH" && existsSync(p1.file),
  );
  expect(
    "no transfer (and so no agent token) exists while it waits",
    (await prisma.fileTransfer.count({ where: { teamId: team.id } })) === 0,
  );
  await rejectRequest(owner.id, team.id, p1.id, "no");
  expect("rejection deletes the staged upload", !existsSync(p1.file));
  const p2 = await push();
  await cancelRequest(operator.id, team.id, p2.id);
  expect("cancelling deletes the staged upload", !existsSync(p2.file));
  const p3 = await push();
  await prisma.commandApprovalRequest.update({
    where: { id: p3.id },
    data: { expiresAt: new Date(Date.now() - 1000) },
  });
  await expireApprovalRequests();
  expect("expiry deletes the staged upload", !existsSync(p3.file));
  const p4 = await push();
  await mustRejectWith("an approved push still needs the device online", "offline", () =>
    approveRequest(owner.id, team.id, p4.id),
  );
  expect(
    "a push approved but not carried out deletes the upload",
    !existsSync(p4.file) &&
      (await prisma.commandApprovalRequest.findUniqueOrThrow({ where: { id: p4.id } }))
        .status === "FAILED",
  );

  console.log("\nFile pull:");
  await mustRejectWith("CONDITIONAL does not hold a pull (stops at offline)", "offline", () =>
    startPull(operatorActor, { deviceId: dev1, remotePath: "/var/log/syslog" }),
  );
  await updateApprovalPolicy(owner.id, team.id, P({ mode: "ALL" }));
  const pull = await startPull(operatorActor, { deviceId: dev1, remotePath: "/etc/shadow" });
  expect("ALL holds a pull", "approval" in pull);
  if ("approval" in pull) {
    const pullId = pull.approval.requestId;
    await mustRejectWith("an approved pull is replayed and stops at offline", "offline", () =>
      approveRequest(owner.id, team.id, pullId),
    );
  }

  console.log("\nAgent update under ALL:");
  await prisma.device.update({
    where: { id: devices[0]!.id },
    data: { arch: "amd64", agentVersion: "0.0.1" },
  });
  const release = await availableUpdate({ arch: "amd64", agentVersion: "0.0.1" });
  if (release) {
    const upd = await requestAgentUpdate(operatorActor, dev1);
    expect("ALL holds an agent update", "approval" in upd);
    if ("approval" in upd && upd.approval) {
      const updId = upd.approval.requestId;
      await mustRejectWith("an approved update re-checks the device", "offline", () =>
        approveRequest(owner.id, team.id, updId),
      );
    }
  } else {
    await mustRejectWith(
      "with no newer signed release nothing is held (normal refusal)",
      "offline",
      () => requestAgentUpdate(operatorActor, dev1),
    );
    console.log("  (no signed release in AGENT_RELEASES_DIR: held-update path not exercised)");
  }

  console.log("\nPolicy lock:");
  const approverUser = await mkUser("policy-approver");
  const approverRole = await prisma.role.create({
    data: {
      teamId: team.id,
      name: "Policy approver",
      rank: 90,
      permissions: ["team:read", "command:read", "command:approve", "team:manage_settings"],
    },
  });
  await prisma.teamMember.create({
    data: { teamId: team.id, userId: approverUser.id, roleId: approverRole.id },
  });
  const lowered = await updateApprovalPolicy(
    owner.id,
    team.id,
    P({ mode: "CONDITIONAL", patterns: ["rm -rf *"] }),
  );
  expect("lowering the mode becomes a pending request", lowered.status === "pending");
  expect(
    "and the policy is unchanged meanwhile",
    (await getApprovalPolicy(team.id)).mode === "ALL",
  );
  const lowerId = lowered.status === "pending" ? lowered.requestId : "";
  await mustReject("the requester cannot approve their own policy change", () =>
    approveRequest(owner.id, team.id, lowerId),
  );
  await mustReject("a member without both permissions cannot approve it", () =>
    approveRequest(operator.id, team.id, lowerId),
  );
  const toOff = await updateApprovalPolicy(owner.id, team.id, P({ mode: "OFF" }));
  await approveRequest(approverUser.id, team.id, lowerId);
  expect(
    "a second member's approval applies it",
    (await getApprovalPolicy(team.id)).mode === "CONDITIONAL",
  );
  const approvedAudit = await prisma.auditLog.findFirst({
    where: { teamId: team.id, action: "TEAM_SETTINGS_UPDATED", targetId: team.id },
    orderBy: { createdAt: "desc" },
    select: { metadata: true },
  });
  const auditMeta = (approvedAudit?.metadata ?? {}) as Record<string, unknown>;
  expect(
    "the audit entry records before, after, request and approver",
    !!auditMeta.before && !!auditMeta.after && auditMeta.approvalRequestId === lowerId &&
      auditMeta.approvedBy === approverUser.id,
  );
  if (toOff.status === "pending") {
    await mustRejectWith("a stale policy change cannot be applied", "changed", () =>
      approveRequest(approverUser.id, team.id, toOff.requestId),
    );
  } else {
    bad("a second weakening is also held", toOff.status);
  }
  const tightened = await updateApprovalPolicy(
    owner.id,
    team.id,
    P({ mode: "CONDITIONAL", patterns: ["rm -rf *", "mkfs*"] }),
  );
  expect("tightening applies immediately", tightened.status === "applied");
  const ttl = await updateApprovalPolicy(
    owner.id,
    team.id,
    P({ mode: "CONDITIONAL", patterns: ["rm -rf *", "mkfs*"], ttlMinutes: 600 }),
  );
  expect("a longer TTL applies immediately (not weakening)", ttl.status === "applied");
  const same = await updateApprovalPolicy(
    owner.id,
    team.id,
    P({ mode: "CONDITIONAL", patterns: ["rm -rf *", "mkfs*"], ttlMinutes: 600 }),
  );
  expect("saving the same policy changes nothing", same.status === "unchanged");
  const relax = await updateApprovalPolicy(
    owner.id,
    team.id,
    P({
      mode: "CONDITIONAL",
      patterns: ["rm -rf *", "mkfs*"],
      ttlMinutes: 600,
      requireForTerminal: false,
    }),
  );
  expect("turning off the terminal toggle is held", relax.status === "pending");
  if (relax.status === "pending") {
    await rejectRequest(approverUser.id, team.id, relax.requestId);
    expect(
      "a rejected change leaves the policy alone",
      (await getApprovalPolicy(team.id)).requireForTerminal === true,
    );
  }
  await prisma.teamMember.deleteMany({ where: { teamId: team.id, userId: approverUser.id } });
  const alone = await updateApprovalPolicy(owner.id, team.id, P({ mode: "OFF" }));
  expect(
    "with no other eligible member a weakening applies, flagged unreviewed",
    alone.status === "applied" && alone.unreviewed,
  );
  expect(
    "and is audited under its own action",
    (await prisma.auditLog.count({
      where: { teamId: team.id, action: "APPROVAL_POLICY_UNREVIEWED" },
    })) > 0,
  );

  console.log("\nSchedules paused when the policy tightens:");
  const NEVER_SOON = "0 0 1 1 *"; // a live worker must not run these
  const one = { deviceIds: [dev1], cron: NEVER_SOON };
  const risky1 = await createSchedule(operator.id, team.id, {
    ...one,
    name: "risky",
    command: "rm -rf /tmp/sched",
  });
  const harmless = await createSchedule(operator.id, team.id, {
    ...one,
    name: "harmless",
    command: "uptime",
  });
  const ownerRisky = await createSchedule(owner.id, team.id, {
    ...one,
    name: "owner risky",
    command: "rm -rf /tmp/owner",
  });
  const patchSched = await createSchedule(operator.id, team.id, {
    ...one,
    name: "patch",
    command: "Security updates",
    patchScope: "security",
  });
  const on = await updateApprovalPolicy(
    owner.id,
    team.id,
    P({ mode: "CONDITIONAL", patterns: ["rm -rf *"] }),
  );
  expect(
    "turning the policy on pauses the 3 unapproved schedules it would hold",
    on.status === "applied" && on.pausedSchedules === 3,
    JSON.stringify(on),
  );
  const statusOf = async (id: string) =>
    (await prisma.schedule.findUniqueOrThrow({ where: { id } })).status;
  expect("a non-approver's held command is paused", (await statusOf(risky1.id)) === "PAUSED");
  expect("a non-approver's patch schedule is paused", (await statusOf(patchSched.id)) === "PAUSED");
  expect("a command the policy would not hold keeps running", (await statusOf(harmless.id)) === "ACTIVE");
  expect("an approver's own unapproved schedule is paused too", (await statusOf(ownerRisky.id)) === "PAUSED");
  expect(
    "each pause is audited",
    (await prisma.auditLog.count({
      where: { teamId: team.id, action: "SCHEDULE_PAUSED_BY_POLICY" },
    })) === 3,
  );
  const resumeRisky = await setScheduleStatus(operator.id, team.id, risky1.id, "ACTIVE");
  expect("resuming it becomes an approval request", !!resumeRisky.approval && (await statusOf(risky1.id)) === "PAUSED");
  const resumeOwn = await setScheduleStatus(owner.id, team.id, ownerRisky.id, "ACTIVE");
  expect("even for an approver resuming their own", !!resumeOwn.approval && (await statusOf(ownerRisky.id)) === "PAUSED");
  await prisma.teamMember.create({ data: { teamId: team.id, userId: approverUser.id, roleId: approverRole.id } });
  await approveRequest(approverUser.id, team.id, resumeOwn.approval!.requestId);
  expect("which another approver can approve", (await statusOf(ownerRisky.id)) === "ACTIVE");
  const tighter = await updateApprovalPolicy(owner.id, team.id, P({ mode: "CONDITIONAL", patterns: ["rm -rf *", "reboot"] }));
  expect(
    "a later tightening leaves an approved schedule running",
    tighter.status === "applied" && (await statusOf(ownerRisky.id)) === "ACTIVE",
  );

  console.log("\nAudit trail:");
  const APPROVAL_ACTIONS = [
    "COMMAND_APPROVAL_REQUESTED",
    "COMMAND_APPROVAL_APPROVED",
    "COMMAND_APPROVAL_REJECTED",
    "COMMAND_APPROVAL_EXPIRED",
    "COMMAND_APPROVAL_CANCELLED",
    "APPROVAL_POLICY_UNREVIEWED",
    "SCHEDULE_PAUSED_BY_POLICY",
    "SCHEDULE_PAUSED",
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
    where: { id: { in: [owner.id, operator.id, outsider.id, approverUser.id] } },
  });

  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await prisma.$disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
