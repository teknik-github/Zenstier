/**
 * RBAC security suite.
 *
 * Calls the service layer directly — exactly what an attacker reaches by
 * POSTing to a Server Action — so it proves the server enforces authority
 * rather than relying on the UI hiding controls.
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { env } from "../src/server/config/env";
import { hashPassword } from "../src/server/modules/auth/password";
import {
  mayRegisterVerifiedEmail,
  registerUser,
} from "../src/server/modules/auth/auth.service";
import {
  acceptInvite,
  createRole,
  createTeam,
  changeMemberRole,
  deleteRole,
  inviteMember,
  removeMember,
  updateRole,
} from "../src/server/modules/teams/team.service";
import { PERMISSIONS } from "../src/server/modules/teams/permissions";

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

/** Asserts the call is rejected. A success here is a security failure. */
async function mustReject(name: string, fn: () => Promise<unknown>) {
  try {
    await fn();
    bad(name, "the operation was ALLOWED");
  } catch (err) {
    ok(`${name} — rejected: ${(err as Error).message}`);
  }
}

async function mustAllow(name: string, fn: () => Promise<unknown>) {
  try {
    await fn();
    ok(name);
  } catch (err) {
    bad(name, `unexpectedly rejected: ${(err as Error).message}`);
  }
}

async function main() {
  const suffix = Date.now();
  const owner = await prisma.user.create({
    data: {
      email: `rbac-owner-${suffix}@test.local`,
      name: "RBAC Owner",
      passwordHash: await hashPassword("not-a-real-password"),
    },
  });
  const admin = await prisma.user.create({
    data: {
      email: `rbac-admin-${suffix}@test.local`,
      name: "RBAC Admin",
      passwordHash: await hashPassword("not-a-real-password"),
    },
  });

  const team = await createTeam(owner.id, `RBAC Test ${suffix}`);
  const roles = await prisma.role.findMany({ where: { teamId: team.id } });
  const roleBy = (name: string) => roles.find((r) => r.name === name)!;

  const ownerRole = roleBy("Owner");   // rank 100
  const adminRole = roleBy("Admin");   // rank 80
  const operator = roleBy("Operator"); // rank 50
  const viewer = roleBy("Viewer");     // rank 10

  const adminMember = await prisma.teamMember.create({
    data: { teamId: team.id, userId: admin.id, roleId: adminRole.id },
  });
  const ownerMember = await prisma.teamMember.findFirstOrThrow({
    where: { teamId: team.id, userId: owner.id },
  });

  const ADMIN_RANK = adminRole.rank;

  console.log("\nTerminal recordings are not in the read-only roles:");
  const has = (role: { permissions: string[] }, p: string) => role.permissions.includes(p);
  for (const [label, allowed] of [
    ["Viewer can read the audit log", has(viewer, "audit:read")],
    ["Viewer cannot read terminal recordings", !has(viewer, "terminal:read_transcripts")],
    ["Operator cannot read terminal recordings", !has(operator, "terminal:read_transcripts")],
    ["Owner and Admin can", has(ownerRole, "terminal:read_transcripts") && has(adminRole, "terminal:read_transcripts")],
  ] as const) {
    if (allowed) ok(label);
    else bad(label, "unexpected role permissions");
  }

  console.log("\nPrivilege escalation (acting as Admin, rank 80):");

  await mustReject("edit own role to gain more permissions", () =>
    updateRole(admin.id, ADMIN_RANK, team.id, adminRole.id, {
      permissions: [...PERMISSIONS],
    }),
  );

  await mustReject("edit the Owner role", () =>
    updateRole(admin.id, ADMIN_RANK, team.id, ownerRole.id, {
      permissions: ["device:read"],
    }),
  );

  await mustReject("delete a role at or above own rank", () =>
    deleteRole(admin.id, ADMIN_RANK, team.id, adminRole.id),
  );

  await mustReject("promote a member to Owner", () =>
    changeMemberRole(admin.id, ADMIN_RANK, team.id, ownerMember.id, ownerRole.id),
  );

  await mustReject("change the Owner's role at all", () =>
    changeMemberRole(admin.id, ADMIN_RANK, team.id, ownerMember.id, viewer.id),
  );

  await mustReject("remove a senior member", () =>
    removeMember(admin.id, ADMIN_RANK, team.id, ownerMember.id),
  );

  await mustReject("invite someone at or above own rank", () =>
    inviteMember(admin.id, ADMIN_RANK, team.id, `x-${suffix}@test.local`, ownerRole.id),
  );

  await mustReject("raise a junior role above own rank", () =>
    updateRole(admin.id, ADMIN_RANK, team.id, operator.id, { rank: 99 }),
  );

  console.log("\nLegitimate operations (still allowed):");

  await mustAllow("edit a junior role's permissions", () =>
    updateRole(admin.id, ADMIN_RANK, team.id, operator.id, {
      permissions: ["device:read", "command:read"],
    }),
  );

  await mustAllow("create a custom role below own rank", () =>
    createRole(admin.id, team.id, {
      name: `On-call ${suffix}`,
      permissions: ["device:read", "command:execute"],
      rank: 30,
    }),
  );

  await mustAllow("invite someone below own rank", () =>
    inviteMember(admin.id, ADMIN_RANK, team.id, `ops-${suffix}@test.local`, viewer.id),
  );

  console.log("\nNo granting what you do not hold:");

  // Admin holds everything except team:manage_settings.
  await mustReject("Admin creates a role carrying team:manage_settings", () =>
    createRole(admin.id, team.id, {
      name: `Settings ${suffix}`,
      permissions: ["device:read", "team:manage_settings"],
      rank: 20,
    }),
  );
  await mustReject("Admin adds team:manage_settings to a junior role", () =>
    updateRole(admin.id, ADMIN_RANK, team.id, operator.id, {
      permissions: ["device:read", "team:manage_settings"],
    }),
  );
  await mustReject("a role at or above own rank, called on the service directly", () =>
    createRole(admin.id, team.id, { name: `High ${suffix}`, permissions: ["device:read"], rank: 90 }),
  );
  await mustAllow("the Owner may grant team:manage_settings", () =>
    createRole(owner.id, team.id, {
      name: `Settings ${suffix}`,
      permissions: ["device:read", "team:manage_settings"],
      rank: 60,
    }),
  );
  const settingsRole = await prisma.role.findFirstOrThrow({ where: { teamId: team.id, name: `Settings ${suffix}` } });
  await mustAllow("Admin may edit a role that already has a permission Admin lacks, without adding any", () =>
    updateRole(admin.id, ADMIN_RANK, team.id, settingsRole.id, {
      permissions: ["device:read", "command:read", "team:manage_settings"],
    }),
  );
  await mustReject("Admin may not assign that role to a member", async () => {
    const u = await prisma.user.create({
      data: { email: `rbac-target-${suffix}@test.local`, passwordHash: await hashPassword("not-a-real-password") },
    });
    const m = await prisma.teamMember.create({ data: { teamId: team.id, userId: u.id, roleId: viewer.id } });
    return changeMemberRole(admin.id, ADMIN_RANK, team.id, m.id, settingsRole.id);
  });
  await mustReject("nor invite someone into it", () =>
    inviteMember(admin.id, ADMIN_RANK, team.id, `settings-${suffix}@test.local`, settingsRole.id),
  );

  // A role that manages roles and members but cannot run anything.
  const manager = await prisma.user.create({
    data: { email: `rbac-manager-${suffix}@test.local`, passwordHash: await hashPassword("not-a-real-password") },
  });
  const managerRole = await prisma.role.create({
    data: {
      teamId: team.id,
      name: `Manager ${suffix}`,
      permissions: ["team:read", "team:manage_roles", "team:manage_members"],
      rank: 60,
    },
  });
  const readOnly = await prisma.role.create({
    data: { teamId: team.id, name: `Reader ${suffix}`, permissions: ["team:read"], rank: 5 },
  });
  await prisma.teamMember.create({ data: { teamId: team.id, userId: manager.id, roleId: managerRole.id } });
  await mustReject("a manager without command:execute creates a role that runs commands", () =>
    createRole(manager.id, team.id, { name: `Runner ${suffix}`, permissions: ["command:execute"], rank: 20 }),
  );
  await mustReject("a manager without command:execute promotes a member to Operator", async () => {
    const u = await prisma.user.create({
      data: { email: `rbac-promote-${suffix}@test.local`, passwordHash: await hashPassword("not-a-real-password") },
    });
    const m = await prisma.teamMember.create({ data: { teamId: team.id, userId: u.id, roleId: readOnly.id } });
    return changeMemberRole(manager.id, 60, team.id, m.id, operator.id);
  });
  await mustReject("a manager without command:execute invites an Operator", () =>
    inviteMember(manager.id, 60, team.id, `op-${suffix}@test.local`, operator.id),
  );
  await mustAllow("a manager may invite into a role within their own permissions", () =>
    inviteMember(manager.id, 60, team.id, `reader-${suffix}@test.local`, readOnly.id),
  );

  // A member limited by a command allowlist cannot mint an unlimited role.
  const limited = await prisma.user.create({
    data: { email: `rbac-limited-${suffix}@test.local`, passwordHash: await hashPassword("not-a-real-password") },
  });
  const limitedRole = await prisma.role.create({
    data: {
      teamId: team.id,
      name: `Limited ${suffix}`,
      permissions: ["team:read", "team:manage_roles", "command:execute", "device:read"],
      commandAllowlist: ["uptime", "systemctl status *"],
      rank: 55,
    },
  });
  await prisma.teamMember.create({ data: { teamId: team.id, userId: limited.id, roleId: limitedRole.id } });
  await mustReject("an allowlisted member creates a role that runs commands without an allowlist", () =>
    createRole(limited.id, team.id, { name: `Free ${suffix}`, permissions: ["command:execute"], rank: 20 }),
  );
  const juniorRunner = await prisma.role.create({
    data: { teamId: team.id, name: `Junior ${suffix}`, permissions: ["command:execute"], commandAllowlist: ["uptime"], rank: 15 },
  });
  await mustReject("an allowlisted member clears a junior role's allowlist", () =>
    updateRole(limited.id, 55, team.id, juniorRunner.id, { commandAllowlist: [] }),
  );
  await mustReject("an allowlisted member widens a junior role's allowlist beyond their own", () =>
    updateRole(limited.id, 55, team.id, juniorRunner.id, { commandAllowlist: ["*"] }),
  );
  await mustAllow("an allowlisted member may set a junior allowlist within their own", () =>
    updateRole(limited.id, 55, team.id, juniorRunner.id, { commandAllowlist: ["uptime", "systemctl status *"] }),
  );

  console.log("\nRegistering from an invite needs the invite link:");
  {
    const originalOpen = env.ALLOW_PUBLIC_REGISTRATION;
    env.ALLOW_PUBLIC_REGISTRATION = false;
    const invitedEmail = `rbac-invitee-${suffix}@test.local`;
    const { token } = await inviteMember(owner.id, ownerRole.rank, team.id, invitedEmail, viewer.id);
    const createdUsers: string[] = [];
    try {
      await mustReject("knowing the invited address is not enough to register", () =>
        registerUser({ name: "Impostor", email: invitedEmail, password: "long-enough-password" }),
      );
      await mustReject("a made-up invite token is refused", () =>
        registerUser(
          { name: "Impostor", email: invitedEmail, password: "long-enough-password" },
          { inviteToken: "zst_inv_not-a-real-token" },
        ),
      );
      await mustReject("the link registers only the invited address", () =>
        registerUser(
          { name: "Other", email: `rbac-other-${suffix}@test.local`, password: "long-enough-password" },
          { inviteToken: token },
        ),
      );
      if (await mayRegisterVerifiedEmail(invitedEmail)) ok("SSO with the verified invited address may still sign up");
      else bad("SSO with the verified invited address may still sign up", "refused");

      const registered = await registerUser(
        { name: "Invitee", email: invitedEmail, password: "long-enough-password" },
        { inviteToken: token },
      ).catch((e: Error) => e);
      if (registered instanceof Error) bad("the invite link registers the invited address", registered.message);
      else {
        createdUsers.push(registered.id);
        const membership = await prisma.teamMember.findFirst({ where: { teamId: team.id, userId: registered.id } });
        const invite = await prisma.teamInvite.findFirst({ where: { teamId: team.id, email: invitedEmail } });
        if (membership?.roleId === viewer.id && membership.invitedById === owner.id)
          ok("the invite link registers the invited address and joins, recording the inviter");
        else bad("the invite link registers the invited address and joins, recording the inviter", JSON.stringify(membership));
        if (invite?.acceptedAt && invite.acceptedById === registered.id) ok("the invite is bound to that account");
        else bad("the invite is bound to that account", JSON.stringify(invite));
      }
      await mustReject("the link cannot be used again", () => acceptInvite(owner.id, token));

      // Two tabs accepting the same link at once: one membership, one claim.
      const raceEmail = `rbac-race-${suffix}@test.local`;
      const raceUser = await prisma.user.create({
        data: { email: raceEmail, passwordHash: await hashPassword("not-a-real-password") },
      });
      createdUsers.push(raceUser.id);
      const race = await inviteMember(owner.id, ownerRole.rank, team.id, raceEmail, viewer.id);
      const both = await Promise.allSettled([acceptInvite(raceUser.id, race.token), acceptInvite(raceUser.id, race.token)]);
      const wins = both.filter((r) => r.status === "fulfilled").length;
      if (wins === 1) ok("one invite accepted twice at once is used once");
      else bad("one invite accepted twice at once is used once", `${wins} succeeded`);
    } finally {
      env.ALLOW_PUBLIC_REGISTRATION = originalOpen;
      for (const id of createdUsers) {
        const personal = await prisma.team.findMany({ where: { isPersonal: true, members: { some: { userId: id } } } });
        await prisma.team.deleteMany({ where: { id: { in: personal.map((t) => t.id) } } });
      }
      await prisma.user.deleteMany({ where: { id: { in: createdUsers } } });
    }
  }

  console.log("\nTeam isolation:");

  const otherOwner = await prisma.user.create({
    data: {
      email: `rbac-outsider-${suffix}@test.local`,
      passwordHash: await hashPassword("not-a-real-password"),
    },
  });
  const otherTeam = await createTeam(otherOwner.id, `Outsider ${suffix}`);
  const otherRole = await prisma.role.findFirstOrThrow({
    where: { teamId: otherTeam.id, name: "Viewer" },
  });

  await mustReject("edit a role belonging to another team", () =>
    updateRole(admin.id, ADMIN_RANK, team.id, otherRole.id, {
      permissions: ["device:read"],
    }),
  );

  await mustReject("remove a member of another team", () =>
    removeMember(admin.id, ADMIN_RANK, team.id, ownerMember.id + "x"),
  );

  console.log("\nLast-owner protection:");
  await mustReject("remove the only Owner", () =>
    removeMember(owner.id, ownerRole.rank, team.id, ownerMember.id),
  );

  // Cleanup
  void adminMember;
  await prisma.team.deleteMany({ where: { id: { in: [team.id, otherTeam.id] } } });
  await prisma.user.deleteMany({
    where: {
      OR: [
        { id: { in: [owner.id, admin.id, otherOwner.id, manager.id, limited.id] } },
        { email: { startsWith: "rbac-", endsWith: `${suffix}@test.local` } },
      ],
    },
  });

  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await prisma.$disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
