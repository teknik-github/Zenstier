/**
 * SSH key, local account and sudo suite.
 *
 * Calls the service layer directly, as approvals:verify does. Facts reports
 * go through `storeFacts`, the worker's path. Changes go through the host
 * access service; the devices are marked online so they get past the online
 * check, and every change is either refused (role allowlist, confirmation,
 * team scoping) or held by the approval policy, so nothing is published to
 * the broker. Point MQTT_URL at a closed port to be sure of that.
 *
 * Uses throwaway teams and removes them afterwards.
 */
import "dotenv/config";
import { generateKeyPairSync } from "node:crypto";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { hashPassword } from "../src/server/modules/auth/password";
import { createTeam, updateRole } from "../src/server/modules/teams/team.service";
import { storeFacts } from "../src/server/modules/devices/facts.service";
import { createRule } from "../src/server/modules/alerts/alert.service";
import { updateApprovalPolicy, approveRequest } from "../src/server/modules/approvals/approval.service";
import type { ApprovalPolicy } from "../src/server/modules/approvals/policy";
import {
  addKey,
  fingerprintOf,
  HostAccessConfirmError,
  listKeyIndex,
  revokeKey,
  setAccountLock,
  refreshFactsAfterHostAccess,
} from "../src/server/modules/host-access/host-access.service";
import { factsSchema } from "../src/lib/protocol";
import { AlertMetric, AuditAction } from "../src/generated/prisma/enums";
import { executeTool } from "../src/server/modules/ai/tools";
import { loadAgentActor } from "../src/server/modules/ai/agent.service";
import { redis } from "../src/server/infrastructure/events/bus";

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
async function mustReject(name: string, fragment: string, fn: () => Promise<unknown>) {
  try {
    await fn();
    bad(name, "the operation was ALLOWED");
  } catch (err) {
    const message = (err as Error).message;
    expect(`${name} — rejected: ${message.slice(0, 120)}`, message.includes(fragment), `expected "${fragment}"`);
  }
}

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

/** A real ed25519 public key blob in OpenSSH wire format. */
function sshEd25519(): string {
  const { publicKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const str = (b: Buffer) => Buffer.concat([Buffer.from([0, 0, 0, b.length]), b]);
  return Buffer.concat([str(Buffer.from("ssh-ed25519")), str(raw)]).toString("base64");
}

function key(user: string, blob: string, comment: string, home = `/home/${user}`) {
  return {
    user,
    file: `${home}/.ssh/authorized_keys`,
    line: 1,
    type: "ssh-ed25519",
    fingerprint: fingerprintOf(blob),
    blob,
    comment,
    options: [],
  };
}

function report(o: Record<string, unknown> = {}) {
  return {
    users: [
      { name: "root", uid: 0, gid: 0, home: "/root", shell: "/bin/bash", login: true, password: "locked", groups: [] },
      { name: "alice", uid: 1000, gid: 1000, home: "/home/alice", shell: "/bin/bash", login: true, password: "set", groups: ["sudo"] },
      { name: "bob", uid: 1001, gid: 1001, home: "/home/bob", shell: "/bin/bash", login: true, password: "set", groups: [] },
      { name: "daemon", uid: 1, gid: 1, home: "/usr/sbin", shell: "/usr/sbin/nologin", login: false, password: "locked", groups: [] },
    ],
    users_total: 4,
    shadow_readable: true,
    groups: [{ name: "sudo", gid: 27, members: ["alice"] }],
    keys: [] as ReturnType<typeof key>[],
    sudo: {
      files: ["/etc/sudoers"],
      rules: [
        { file: "/etc/sudoers", line: 20, kind: "spec", text: "root ALL=(ALL:ALL) ALL" },
        { file: "/etc/sudoers", line: 23, kind: "spec", text: "%sudo ALL=(ALL:ALL) ALL" },
      ],
      principals: [
        { kind: "user", name: "root", all_commands: true },
        { kind: "group", name: "sudo", all_commands: true },
      ],
    },
    sshd: {
      installed: true,
      source: "sshd -T",
      permit_root_login: "without-password",
      password_authentication: "no",
      pubkey_authentication: "yes",
      authorized_keys_file: [".ssh/authorized_keys", ".ssh/authorized_keys2"],
      ports: [22],
      allow_users: [],
      allow_groups: [],
      deny_users: [],
      deny_groups: [],
    },
    ...o,
  };
}

async function main() {
  // A running worker's stale-device reaper marks this suite's simulated
  // devices offline (they never send a heartbeat), so dispatches fail.
  const { readWorkerHeartbeat } = await import("../src/server/modules/metrics/worker-heartbeat");
  if (await readWorkerHeartbeat()) {
    console.error("A Zenstier worker is running against this database. Stop it first: its reaper marks this suite's simulated devices offline.");
    process.exit(2);
  }
  const suffix = Date.now();
  const mkUser = async (tag: string) =>
    prisma.user.create({
      data: {
        email: `hostaccess-${tag}-${suffix}@test.local`,
        name: `HostAccess ${tag}`,
        passwordHash: await hashPassword("not-a-real-password"),
      },
    });
  const owner = await mkUser("owner");
  const admin = await mkUser("admin");
  const operator = await mkUser("operator");
  const outsider = await mkUser("outsider");

  const team = await createTeam(owner.id, `HostAccess Test ${suffix}`);
  const otherTeam = await createTeam(outsider.id, `HostAccess Outsider ${suffix}`);
  try {
    const roles = await prisma.role.findMany({ where: { teamId: team.id } });
    const roleBy = (name: string) => roles.find((r) => r.name === name)!;
    await prisma.teamMember.createMany({
      data: [
        { teamId: team.id, userId: admin.id, roleId: roleBy("Admin").id },
        { teamId: team.id, userId: operator.id, roleId: roleBy("Operator").id },
      ],
    });

    console.log("\nPermission model:");
    expect("Owner holds host_access:manage", roleBy("Owner").permissions.includes("host_access:manage"));
    expect("Admin holds host_access:manage", roleBy("Admin").permissions.includes("host_access:manage"));
    expect("Operator does not", !roleBy("Operator").permissions.includes("host_access:manage"));
    expect("Viewer does not", !roleBy("Viewer").permissions.includes("host_access:manage"));
    // The grant migration, replayed on a system role that predates it.
    await prisma.role.update({
      where: { id: roleBy("Admin").id },
      data: { permissions: roleBy("Admin").permissions.filter((p) => p !== "host_access:manage") },
    });
    const { readFileSync } = await import("node:fs");
    const grant = readFileSync(
      "prisma/migrations/20261217130100_grant_host_access_to_system_roles/migration.sql",
      "utf8",
    );
    await prisma.$executeRawUnsafe(grant);
    await prisma.$executeRawUnsafe(grant); // idempotent
    const adminAfter = await prisma.role.findUniqueOrThrow({ where: { id: roleBy("Admin").id } });
    expect(
      "grant migration gives system Admin roles the permission once",
      adminAfter.permissions.filter((p) => p === "host_access:manage").length === 1,
    );
    const operatorAfter = await prisma.role.findUniqueOrThrow({ where: { id: roleBy("Operator").id } });
    expect("and leaves Operator alone", !operatorAfter.permissions.includes("host_access:manage"));

    const mkDevice = (teamId: string, userId: string, name: string) =>
      prisma.device.create({
        data: { userId, teamId, deviceId: `hostaccess-${suffix}-${name}`, name: `${name}-${suffix}`, status: "OFFLINE" },
      });
    const web = await mkDevice(team.id, owner.id, "web");
    const db = await mkDevice(team.id, owner.id, "db");
    const foreign = await mkDevice(otherTeam.id, outsider.id, "foreign");

    for (const metric of [AlertMetric.SSH_KEY_ADDED, AlertMetric.SUDO_GRANTED, AlertMetric.LOCAL_USER_ADDED]) {
      await createRule(owner.id, team.id, { name: `ha ${metric}`, metric, threshold: 1, forMinutes: 1 });
    }
    const alerts = async (metric: AlertMetric) =>
      prisma.auditLog.count({
        where: { teamId: team.id, action: AuditAction.ALERT_FIRED, metadata: { path: ["metric"], equals: metric } },
      });
    const audits = (action: AuditAction, deviceId = web.id) =>
      prisma.auditLog.findMany({ where: { teamId: team.id, action, targetId: deviceId } });

    const aliceKey = sshEd25519();
    const bobKey = sshEd25519();
    const sharedKey = sshEd25519();
    const rootKey = sshEd25519();
    const send = (device: { deviceId: string }, ha: unknown) =>
      storeFacts(device.deviceId, factsSchema.parse({ host_access: ha }));

    console.log("\nBaseline and change detection:");
    await send(web, report({ keys: [key("alice", aliceKey, "alice@laptop"), key("root", rootKey, "ops", "/root")] }));
    await send(db, report({ keys: [key("alice", aliceKey, "alice@laptop"), key("bob", sharedKey, "shared")] }));
    const baseline = await prisma.auditLog.count({
      where: { teamId: team.id, action: { in: [AuditAction.ALERT_FIRED, AuditAction.HOST_ACCESS_KEY_ADDED, AuditAction.HOST_ACCESS_SUDO_GRANTED, AuditAction.HOST_ACCESS_USER_ADDED] } },
    });
    expect("first report is a baseline: no audits, no alerts", baseline === 0, `${baseline} entries`);
    const stored = await prisma.deviceFacts.findUnique({ where: { deviceId: web.id } });
    expect("snapshot stored", Array.isArray((stored?.hostAccess as { keys?: unknown[] } | null)?.keys));

    await send(web, report({ keys: [key("alice", aliceKey, "alice@laptop"), key("root", rootKey, "ops", "/root")] }));
    expect("an unchanged report fires nothing", (await alerts(AlertMetric.SSH_KEY_ADDED)) === 0);

    await send(
      web,
      report({
        keys: [key("alice", aliceKey, "alice@laptop"), key("root", rootKey, "ops", "/root"), key("bob", bobKey, "bob@new")],
      }),
    );
    const added = await audits(AuditAction.HOST_ACCESS_KEY_ADDED);
    expect("added key audited", added.length === 1 && (added[0]!.metadata as { user?: string }).user === "bob");
    expect("SSH_KEY_ADDED fired", (await alerts(AlertMetric.SSH_KEY_ADDED)) === 1);

    const withSudo = report({
      keys: [key("alice", aliceKey, "alice@laptop"), key("root", rootKey, "ops", "/root"), key("bob", bobKey, "bob@new")],
      groups: [{ name: "sudo", gid: 27, members: ["alice", "bob"] }],
      users: [
        ...report().users,
        { name: "mallory", uid: 1002, gid: 1002, home: "/home/mallory", shell: "/bin/bash", login: true, password: "empty", groups: [] },
        { name: "svc", uid: 998, gid: 998, home: "/var/lib/svc", shell: "/usr/sbin/nologin", login: false, password: "locked", groups: [] },
      ],
      users_total: 6,
    });
    await send(web, withSudo);
    const sudoAudit = await audits(AuditAction.HOST_ACCESS_SUDO_GRANTED);
    expect(
      "bob joining %sudo audited as a sudo grant via the group",
      sudoAudit.some((a) => (a.metadata as { principal?: string; via?: string }).principal === "bob" && (a.metadata as { via?: string }).via === "%sudo"),
    );
    expect("SUDO_GRANTED fired", (await alerts(AlertMetric.SUDO_GRANTED)) === 1);
    expect("two accounts audited", (await audits(AuditAction.HOST_ACCESS_USER_ADDED)).length === 2);
    expect("LOCAL_USER_ADDED only for the login account", (await alerts(AlertMetric.LOCAL_USER_ADDED)) === 1);

    // The same report again within the hour: no duplicate alerts.
    await send(web, report({ keys: [key("alice", aliceKey, "alice@laptop"), key("root", rootKey, "ops", "/root")] }));
    expect("key and sudo removals audited", (await audits(AuditAction.HOST_ACCESS_KEY_REMOVED)).length === 1 && (await audits(AuditAction.HOST_ACCESS_SUDO_REVOKED)).length === 1);
    await send(web, withSudo);
    expect("re-adding within the hour does not page twice", (await alerts(AlertMetric.SSH_KEY_ADDED)) === 1 && (await alerts(AlertMetric.SUDO_GRANTED)) === 1);

    // Unreadable homes and a missing section are not "keys removed".
    const unreadable = { ...withSudo, users: withSudo.users.map((u) => (u.name === "bob" ? { ...u, keys_error: "permission denied" } : u)), keys: withSudo.keys.filter((k) => k.user !== "bob") };
    const beforeRemovals = (await audits(AuditAction.HOST_ACCESS_KEY_REMOVED)).length;
    await send(web, unreadable);
    expect("unreadable home: no removal audited", (await audits(AuditAction.HOST_ACCESS_KEY_REMOVED)).length === beforeRemovals);
    await storeFacts(web.deviceId, factsSchema.parse({}));
    const cleared = await prisma.deviceFacts.findUnique({ where: { deviceId: web.id } });
    expect("a report without the section clears the snapshot", cleared?.hostAccess === null);
    await send(web, withSudo);
    expect("and the next report is a fresh baseline", (await audits(AuditAction.HOST_ACCESS_KEY_REMOVED)).length === beforeRemovals && (await audits(AuditAction.HOST_ACCESS_KEY_ADDED)).length === 2);

    console.log("\nTeam isolation:");
    await send(foreign, report({ keys: [key("alice", sharedKey, "outsider")] }));
    expect(
      "the other team's report audits only there (baseline anyway)",
      (await prisma.auditLog.count({ where: { teamId: team.id, targetId: foreign.id } })) === 0,
    );
    const index = await listKeyIndex(team.id);
    const shared = index.keys.find((k) => k.fingerprint === fingerprintOf(sharedKey));
    expect(
      "key index lists only this team's devices",
      !!shared && shared.locations.every((l) => l.deviceId !== foreign.deviceId) && index.devices.every((d) => d.deviceId !== foreign.deviceId),
    );
    expect("key index groups a key across hosts", index.keys.find((k) => k.fingerprint === fingerprintOf(aliceKey))?.locations.length === 2);
    await prisma.device.updateMany({ where: { id: { in: [web.id, db.id, foreign.id] } }, data: { status: "ONLINE" } });
    await mustReject("revoke on another team's device id", "No matching devices", () =>
      revokeKey(owner.id, team.id, { fingerprint: fingerprintOf(sharedKey), deviceIds: [foreign.deviceId], users: [], confirm: {} }),
    );
    await mustReject("add on another team's device id", "No matching devices", () =>
      addKey(owner.id, team.id, { deviceIds: [foreign.deviceId], user: "alice", publicKey: `ssh-ed25519 ${bobKey}`, options: noOptions, confirm: {} }),
    );

    console.log("\nGuard rails:");
    await updateApprovalPolicy(owner.id, team.id, P({ mode: "ALL" }));
    try {
      await revokeKey(owner.id, team.id, { fingerprint: fingerprintOf(rootKey), deviceIds: [web.deviceId], users: [], confirm: {} });
      bad("revoking a root key needs confirmation", "sent without confirmation");
    } catch (err) {
      expect("revoking a root key needs confirmation", err instanceof HostAccessConfirmError && err.root.length === 1, String(err));
    }
    try {
      await revokeKey(owner.id, team.id, { fingerprint: fingerprintOf(sharedKey), deviceIds: null, users: [], confirm: {} });
      bad("removing an account's last key needs confirmation", "sent without confirmation");
    } catch (err) {
      expect(
        "removing an account's last key needs confirmation (bob on db)",
        err instanceof HostAccessConfirmError && err.lastKey.some((l) => l.startsWith("bob@")),
        String(err),
      );
    }
    await mustReject("adding a key to root without confirmation", "touches root", () =>
      addKey(owner.id, team.id, { deviceIds: [web.deviceId], user: "root", publicKey: `ssh-ed25519 ${bobKey}`, options: noOptions, confirm: {} }),
    );
    await mustReject("a pasted private key / garbage", "", () =>
      addKey(owner.id, team.id, { deviceIds: [web.deviceId], user: "alice", publicKey: "-----BEGIN OPENSSH PRIVATE KEY-----", options: noOptions, confirm: {} }),
    );
    await mustReject("an account the inventory does not know", "no account named", () =>
      addKey(owner.id, team.id, { deviceIds: [web.deviceId], user: "nosuch", publicKey: `ssh-ed25519 ${bobKey}`, options: noOptions, confirm: {} }),
    );
    await mustReject("locking root", "uid 0", () => setAccountLock(owner.id, team.id, { deviceIds: [web.deviceId], user: "root", lock: true }));

    console.log("\nDispatch path (approval policy ALL holds everything):");
    const before = await prisma.command.count({ where: { teamId: team.id } });
    const revoked = await revokeKey(owner.id, team.id, {
      fingerprint: fingerprintOf(aliceKey),
      deviceIds: null,
      users: [],
      confirm: { lastKey: true },
    });
    expect("revoke everywhere is held for approval, not dispatched", revoked.approvals.length === 1 && revoked.dispatched.length === 0, JSON.stringify(revoked));
    const held = await prisma.commandApprovalRequest.findUniqueOrThrow({ where: { id: revoked.approvals[0]!.requestId } });
    const heldOrigin = held.dispatchOrigin as { hostAccess?: string } | null;
    expect("held request keeps origin.hostAccess", typeof heldOrigin?.hostAccess === "string" && heldOrigin.hostAccess.includes("SHA256:"), JSON.stringify(heldOrigin));
    expect("held request covers both hosts carrying the key", held.deviceIds.length === 2);
    expect(
      "held script is the generated one, matching the reported key text",
      held.command.includes(aliceKey),
    );
    const addHeld = await addKey(owner.id, team.id, {
      deviceIds: [web.deviceId, db.deviceId],
      user: "bob",
      publicKey: `ssh-ed25519 ${sshEd25519()} new@laptop`,
      options: { ...noOptions, restrict: true, from: ["10.0.0.0/8"] },
      confirm: {},
    });
    expect("add is held too", addHeld.approvals.length >= 1 && addHeld.dispatched.length === 0);
    const lockHeld = await setAccountLock(owner.id, team.id, { deviceIds: [web.deviceId], user: "mallory", lock: true });
    expect("lock is held too", lockHeld.approvals.length === 1);
    expect("nothing was dispatched", (await prisma.command.count({ where: { teamId: team.id } })) === before);
    const dispatchAudits = await prisma.auditLog.findMany({
      where: { teamId: team.id, action: AuditAction.COMMAND_APPROVAL_REQUESTED },
    });
    expect(
      "approval requests audited with the host access description",
      dispatchAudits.length >= 3 && dispatchAudits.every((a) => typeof (a.metadata as { hostAccess?: string }).hostAccess === "string"),
      `${dispatchAudits.length} entries`,
    );
    await mustReject("the requester cannot approve their own change", "", () => approveRequest(owner.id, team.id, held.id));

    console.log("\nRole allowlist:");
    await updateApprovalPolicy(owner.id, team.id, P({ mode: "OFF" }));
    await updateRole(owner.id, 100, team.id, roleBy("Operator").id, {
      permissions: [...operatorAfter.permissions, "host_access:manage"],
      commandAllowlist: ["uptime"],
    });
    await mustReject("an allowlisted operator cannot run a key change", "allow", () =>
      revokeKey(operator.id, team.id, { fingerprint: fingerprintOf(bobKey), deviceIds: [web.deviceId], users: [], confirm: { lastKey: true } }),
    );

    console.log("\nRefresh after a change:");
    const plain = await prisma.commandBatch.create({
      data: { teamId: team.id, userId: owner.id, command: "uptime" },
    });
    const plainCmd = await prisma.command.create({
      data: {
        teamId: team.id,
        userId: owner.id,
        deviceId: web.id,
        batchId: plain.id,
        correlationId: `hostaccess-${suffix}`,
        command: "uptime",
        status: "SUCCEEDED",
      },
    });
    const facts0 = await prisma.deviceFacts.findUniqueOrThrow({ where: { deviceId: web.id } });
    await refreshFactsAfterHostAccess(web.deviceId, plainCmd.id);
    const facts1 = await prisma.deviceFacts.findUniqueOrThrow({ where: { deviceId: web.id } });
    expect("an ordinary command does not trigger an inventory request", facts0.requestedAt?.getTime() === facts1.requestedAt?.getTime());

    console.log("\nAI tool:");
    const sessionCtx = (actor: Awaited<ReturnType<typeof loadAgentActor>>) => ({
      actor,
      sessionId: "verify",
      onProposal() {},
      onMemory() {},
      proposalsThisTurn: 0,
      runbookDraftsThisTurn: 0,
    });
    const ownerActor = await loadAgentActor(owner.id, team.id);
    const r = await executeTool(sessionCtx(ownerActor), { id: "1", name: "list_host_access", arguments: JSON.stringify({ device: web.name }) });
    expect("list_host_access reads the device", r.ok && r.content.includes("mallory") && r.content.includes(fingerprintOf(bobKey)), r.content.slice(0, 200));
    expect("its output is wrapped as untrusted", r.content.includes("untrusted"));
    const foreignTry = await executeTool(sessionCtx(ownerActor), { id: "2", name: "list_host_access", arguments: JSON.stringify({ device: foreign.deviceId }) });
    expect("another team's device is not found", !foreignTry.ok || !foreignTry.content.includes("outsider"), foreignTry.content.slice(0, 200));
    const only = await executeTool(sessionCtx(ownerActor), { id: "3", name: "list_host_access", arguments: JSON.stringify({ device: web.deviceId, user: "alice" }) });
    expect("user filter narrows the keys", only.ok && !only.content.includes(fingerprintOf(bobKey)));
    await prisma.role.update({ where: { id: roleBy("Viewer").id }, data: { permissions: ["ai:use"] } });
    const viewer = await mkUser("viewer");
    await prisma.teamMember.create({ data: { teamId: team.id, userId: viewer.id, roleId: roleBy("Viewer").id } });
    const denied = await executeTool(sessionCtx(await loadAgentActor(viewer.id, team.id)), {
      id: "4",
      name: "list_host_access",
      arguments: JSON.stringify({ device: web.deviceId }),
    });
    expect("without device:read the tool is refused", !denied.ok && denied.content.includes("device:read"));
    await prisma.user.delete({ where: { id: viewer.id } }).catch(() => {});

  } finally {
    await prisma.team.deleteMany({ where: { id: { in: [team.id, otherTeam.id] } } });
    await prisma.user.deleteMany({ where: { email: { startsWith: "hostaccess-", endsWith: `-${suffix}@test.local` } } });
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  await prisma.$disconnect();
  redis().disconnect();
  process.exit(failed ? 1 : 0);
}

const noOptions = {
  from: [],
  restrict: false,
  noPortForwarding: false,
  noAgentForwarding: false,
  noX11Forwarding: false,
  noPty: false,
};

main().catch(async (err) => {
  console.error(err);
  await prisma.$disconnect();
  process.exit(1);
});
