/**
 * IP restrictions, account lockout and the client-address rule.
 *
 * Calls the service layer directly, as rbac:verify and approvals:verify do,
 * so it proves the server enforces the rules rather than the UI. Needs
 * Postgres and Redis; nothing reaches the MQTT broker (the enrollment case
 * stops before the broker is touched).
 *
 * TRUSTED_PROXIES and BLOCKED_IPS are flipped in-process on the parsed env, so
 * the result does not depend on what .env says. Requests carry the address in
 * X-Forwarded-For exactly as a reverse proxy would write it.
 */
import "dotenv/config";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { redis } from "../src/server/infrastructure/events/bus";
import { env } from "../src/server/config/env";
import { hashPassword } from "../src/server/modules/auth/password";
import { createTeam } from "../src/server/modules/teams/team.service";
import type { TeamContext } from "../src/server/modules/teams/context";
import type { Permission } from "../src/server/modules/teams/permissions";
import { clientAddress } from "../src/server/infrastructure/net/client-ip";
import { checkTeamIpAccess, recordIpDenial } from "../src/server/modules/access/ip-policy";
import {
  AccessPolicyError,
  resetTeamIpPolicy,
  updateTeamIpPolicy,
} from "../src/server/modules/access/team-ip-policy.service";
import { unlockMember } from "../src/server/modules/access/lockout.service";
import {
  currentSessionVersion,
  revokeAllSessions,
} from "../src/server/modules/access/sessions.service";
import { attemptPasswordLogin } from "../src/server/modules/auth/login.service";
import { completeSsoSecondFactor, isSsoSecondFactorDone } from "../src/server/modules/auth/sso";
import { sessionFromToken, sessionJwt } from "../src/server/modules/auth/session-callbacks";
import {
  beginTotpSetup,
  confirmTotpSetup,
  disableTotp,
  sealLegacyTotpSecrets,
  TotpError,
  verifyFreshTotp,
  verifySecondFactor,
} from "../src/server/modules/auth/totp.service";
import { currentCounter, generateCode } from "../src/server/modules/auth/totp";
import { openTotpSecret } from "../src/server/modules/auth/totp.service";
import {
  checkStepUpGrant,
  encodeStepUpGrant,
  isStepUpGrantValid,
  issueStepUpGrant,
  STEP_UP_TTL_MS,
} from "../src/server/modules/auth/step-up";
import { createApiToken } from "../src/server/modules/api/api-token.service";
import { ApiError, authenticateApi } from "../src/server/modules/api/api-auth";
import {
  consumeEnrollmentToken,
  EnrollmentError,
  hashToken,
} from "../src/server/modules/tokens/token.service";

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

/** Headers as a reverse proxy appending to X-Forwarded-For would send them. */
function fromIp(xff: string, extra: Record<string, string> = {}): Headers {
  return new Headers({ "x-forwarded-for": xff, "user-agent": "access-verify", ...extra });
}

async function apiStatus(token: string, xff: string): Promise<number> {
  try {
    await authenticateApi(
      new Request("http://localhost/api/v1/devices", {
        headers: fromIp(xff, { authorization: `Bearer ${token}` }),
      }),
    );
    return 200;
  } catch (err) {
    if (err instanceof ApiError) return err.status;
    throw err;
  }
}

async function main() {
  const originalProxies = env.TRUSTED_PROXIES;
  const originalBlocked = env.BLOCKED_IPS;
  // One appending proxy in front, the common nginx/Caddy setup.
  env.TRUSTED_PROXIES = "1";
  env.BLOCKED_IPS = [];

  const suffix = Date.now();
  const password = "correct-horse-battery";
  const cleanupEmails: string[] = [];
  const cleanupKeys: string[] = [];
  const mkUser = async (tag: string) =>
    prisma.user.create({
      data: {
        email: `access-${tag}-${suffix}@test.local`,
        name: `Access ${tag}`,
        passwordHash: await hashPassword(password),
      },
    });
  const owner = await mkUser("owner");
  const member = await mkUser("member");
  const team = await createTeam(owner.id, `Access Test ${suffix}`);
  const roles = await prisma.role.findMany({ where: { teamId: team.id } });
  const roleBy = (name: string) => roles.find((r) => r.name === name)!;
  const membership = await prisma.teamMember.create({
    data: { teamId: team.id, userId: member.id, roleId: roleBy("Operator").id },
  });
  const ownerRole = roleBy("Owner");
  const ownerPerms = new Set(ownerRole.permissions as Permission[]);
  const ownerCtx: TeamContext = {
    user: { id: owner.id, email: owner.email, name: owner.name },
    team: { id: team.id, name: team.name, slug: team.slug, isPersonal: false },
    role: { id: ownerRole.id, name: ownerRole.name, rank: ownerRole.rank, isSystem: true },
    permissions: ownerPerms,
    can: (p) => ownerPerms.has(p),
    require: () => {},
  };
  const actor = { userId: owner.id, teamId: team.id };
  const teamRow = () =>
    prisma.team.findUniqueOrThrow({
      where: { id: team.id },
      select: { ipAllowlist: true, ipBlocklist: true },
    });
  const dashboardAllowed = async (xff: string) =>
    checkTeamIpAccess(await teamRow(), clientAddress(fromIp(xff))).allowed;

  try {
    // ── Client address ──────────────────────────────────────────────────
    console.log("\nClient address");
    expect(
      "one proxy: the right-most X-Forwarded-For element is the client",
      clientAddress(fromIp("10.9.9.9, 203.0.113.7")).ip === "203.0.113.7" &&
        clientAddress(fromIp("10.9.9.9, 203.0.113.7")).trusted,
    );
    expect(
      "IPv4-mapped IPv6 is normalised",
      clientAddress(fromIp("::ffff:203.0.113.7")).ip === "203.0.113.7",
    );
    env.TRUSTED_PROXIES = "";
    const spoofed = clientAddress(fromIp("10.1.2.3"));
    expect("no trusted proxy: the address is unverified", spoofed.trusted === false);
    expect(
      "no trusted proxy: X-Real-IP is ignored too",
      clientAddress(new Headers({ "x-real-ip": "10.1.2.3" })).ip === null,
    );
    env.TRUSTED_PROXIES = "1";

    // ── Team allowlist ──────────────────────────────────────────────────
    console.log("\nTeam allowlist");
    expect("no list: any address may use the team", await dashboardAllowed("198.51.100.1"));

    try {
      await updateTeamIpPolicy(
        actor,
        { allowlist: "10.0.0.0/8\n2001:db8::/32", blocklist: "", confirmLockout: false },
        clientAddress(fromIp("192.0.2.50")),
      );
      bad("self-lockout refused", "a list excluding the saver was SAVED");
    } catch (err) {
      expect(
        "self-lockout refused without confirmation",
        err instanceof AccessPolicyError && err.needsConfirmation,
        String(err),
      );
    }
    expect("refused save changed nothing", (await teamRow()).ipAllowlist.length === 0);

    try {
      await updateTeamIpPolicy(
        actor,
        { allowlist: "10.0.0.0/8", blocklist: "10.1.2.3", confirmLockout: false },
        clientAddress(fromIp("10.1.2.3")),
      );
      bad("blocklisting own address refused", "it was SAVED");
    } catch (err) {
      expect(
        "blocklisting the saver's own address also needs confirmation",
        err instanceof AccessPolicyError && err.needsConfirmation,
      );
    }

    env.TRUSTED_PROXIES = "";
    try {
      await updateTeamIpPolicy(
        actor,
        { allowlist: "10.0.0.0/8", blocklist: "", confirmLockout: true },
        clientAddress(fromIp("10.1.2.3")),
      );
      bad("allowlist without trusted proxy refused", "it was SAVED");
    } catch (err) {
      expect(
        "an allowlist cannot be saved at all without TRUSTED_PROXIES, even confirmed",
        err instanceof AccessPolicyError && !err.needsConfirmation,
      );
    }
    env.TRUSTED_PROXIES = "1";

    try {
      await updateTeamIpPolicy(
        actor,
        { allowlist: "nonsense", blocklist: "", confirmLockout: true },
        clientAddress(fromIp("10.1.2.3")),
      );
      bad("malformed entry refused", "it was SAVED");
    } catch (err) {
      expect("a malformed entry is refused", err instanceof AccessPolicyError);
    }

    const saved = await updateTeamIpPolicy(
      actor,
      { allowlist: "10.0.0.0/8\n2001:DB8::/32 # v6 office", blocklist: "", confirmLockout: false },
      clientAddress(fromIp("10.1.2.3")),
    );
    expect(
      "a list including the saver is saved, normalised",
      saved.allowlist.join(",") === "10.0.0.0/8,2001:db8::/32",
      saved.allowlist.join(","),
    );
    expect("listed IPv4 is allowed", await dashboardAllowed("10.200.0.1"));
    expect("listed IPv6 is allowed", await dashboardAllowed("[2001:db8::42]:5555"));
    expect("IPv4-mapped form of a listed address is allowed", await dashboardAllowed("::ffff:10.0.0.9"));
    expect("unlisted address is denied", !(await dashboardAllowed("198.51.100.1")));
    expect(
      "a client-supplied prefix cannot smuggle a listed address",
      !(await dashboardAllowed("10.0.0.1, 198.51.100.1")),
    );

    env.TRUSTED_PROXIES = "";
    expect(
      "spoofed X-Forwarded-For is ignored without a trusted proxy",
      !(await dashboardAllowed("10.0.0.1")),
    );
    env.TRUSTED_PROXIES = "1";

    await updateTeamIpPolicy(
      actor,
      { allowlist: "10.0.0.0/8", blocklist: "10.66.0.0/16", confirmLockout: false },
      clientAddress(fromIp("10.1.2.3")),
    );
    expect("team blocklist wins over the allowlist", !(await dashboardAllowed("10.66.1.1")));
    await updateTeamIpPolicy(
      actor,
      { allowlist: "10.0.0.0/8", blocklist: "", confirmLockout: false },
      clientAddress(fromIp("10.1.2.3")),
    );

    // ── API tokens: token list AND team list ─────────────────────────────
    console.log("\nAPI tokens");
    try {
      await createApiToken(ownerCtx, {
        name: "bad",
        permissions: ["device:read"],
        expiresInDays: 1,
        allowedCidrs: "10.0.0.0/33",
      });
      bad("malformed token range refused", "token CREATED");
    } catch {
      ok("malformed token range refused");
    }
    const open = await createApiToken(ownerCtx, {
      name: "unrestricted",
      permissions: ["device:read"],
      expiresInDays: 1,
    });
    const pinned = await createApiToken(ownerCtx, {
      name: "ci-runner",
      permissions: ["device:read"],
      expiresInDays: 1,
      allowedCidrs: "10.1.0.0/16, 192.0.2.0/24",
    });
    expect("unrestricted token works from a team-allowed address", (await apiStatus(open.plaintext, "10.5.5.5")) === 200);
    expect("unrestricted token is still bound by the team list", (await apiStatus(open.plaintext, "198.51.100.1")) === 403);
    expect("pinned token works inside both lists", (await apiStatus(pinned.plaintext, "10.1.2.3")) === 200);
    expect(
      "pinned token refused outside its own list (team allows it)",
      (await apiStatus(pinned.plaintext, "10.2.0.1")) === 403,
    );
    expect(
      "pinned token refused outside the team list (token allows it)",
      (await apiStatus(pinned.plaintext, "192.0.2.5")) === 403,
    );
    env.TRUSTED_PROXIES = "";
    expect(
      "spoofed X-Forwarded-For does not satisfy a token list without a trusted proxy",
      (await apiStatus(pinned.plaintext, "10.1.2.3")) === 403,
    );
    env.TRUSTED_PROXIES = "1";
    const stored = await prisma.apiToken.findUniqueOrThrow({ where: { id: pinned.id } });
    expect(
      "token list is stored normalised",
      stored.allowedCidrs.join(",") === "10.1.0.0/16,192.0.2.0/24",
      stored.allowedCidrs.join(","),
    );

    // ── Denial audit, rate-limited ──────────────────────────────────────
    console.log("\nAudit");
    const denialRows = await prisma.auditLog.findMany({
      where: { teamId: team.id, action: "ACCESS_DENIED_IP" },
    });
    expect("API denials are audited", denialRows.some((r) => r.targetId === pinned.id));
    const deniedAddress = clientAddress(fromIp("203.0.113.99"));
    for (let i = 0; i < 5; i++) {
      await recordIpDenial({
        teamId: team.id,
        userId: member.id,
        address: deniedAddress,
        reason: "not_listed",
        scope: "team",
        via: "dashboard",
      });
    }
    const repeated = await prisma.auditLog.count({
      where: { teamId: team.id, action: "ACCESS_DENIED_IP", ipAddress: "203.0.113.99" },
    });
    expect("five identical denials write one audit row", repeated === 1, `${repeated} rows`);

    // ── Server blocklist ────────────────────────────────────────────────
    console.log("\nServer blocklist");
    env.BLOCKED_IPS = ["10.1.2.0/24"];
    expect("server blocklist refuses the API", (await apiStatus(pinned.plaintext, "10.1.2.3")) === 403);
    expect("server blocklist refuses the dashboard", !(await dashboardAllowed("10.1.2.3")));
    const blockedLogin = await attemptPasswordLogin(
      { email: owner.email, password },
      fromIp("10.1.2.3"),
    );
    expect(
      "server blocklist refuses sign-in, even with the right password",
      !blockedLogin.ok && blockedLogin.reason === "ip_blocked",
    );
    env.BLOCKED_IPS = [];

    // ── Enrollment token restriction (stops before the broker) ──────────
    console.log("\nEnrollment");
    const device = await prisma.device.create({
      data: {
        userId: owner.id,
        teamId: team.id,
        deviceId: `access-${suffix}`,
        name: "access-enroll",
        status: "UNKNOWN",
      },
    });
    const enrollPlain = `zst_ent_access_${suffix}`;
    const enrollToken = await prisma.authToken.create({
      data: {
        userId: owner.id,
        teamId: team.id,
        deviceId: device.id,
        tokenPrefix: enrollPlain.slice(0, 16),
        tokenHash: hashToken(enrollPlain),
        mqttUsername: device.deviceId,
        mqttPasswordHash: "unused",
        expiresAt: new Date(Date.now() + 3_600_000),
        allowedCidrs: ["192.0.2.0/24"],
      },
    });
    const enrollCode = async (xff: string) => {
      try {
        await consumeEnrollmentToken(enrollPlain, {}, clientAddress(fromIp(xff)));
        return "ok";
      } catch (err) {
        return err instanceof EnrollmentError ? err.code : String(err);
      }
    };
    expect("enrollment from outside the token's list refused", (await enrollCode("198.51.100.1")) === "ip_not_allowed");
    const afterDenial = await prisma.authToken.findUniqueOrThrow({ where: { id: enrollToken.id } });
    expect("a refused enrollment does not consume the token", afterDenial.status === "ACTIVE");
    // This hand-made token has no broker credential behind it, so passing
    // the IP check ends at the broker refusing setClientPassword; the claim
    // is then rolled back and the token stays usable.
    const inside = await enrollCode("192.0.2.10");
    expect("enrollment from inside the list passes the address check", inside !== "ip_not_allowed", inside);
    const afterInside = await prisma.authToken.findUniqueOrThrow({ where: { id: enrollToken.id } });
    expect("a failed enrollment after the claim leaves the token usable", afterInside.status === "ACTIVE");

    // ── Account lockout ─────────────────────────────────────────────────
    console.log("\nAccount lockout");
    const threshold = env.LOGIN_LOCKOUT_THRESHOLD;
    const ghost = `access-nobody-${suffix}@test.local`;
    const trail = async (email: string) => {
      const reasons: string[] = [];
      for (let i = 0; i < threshold; i++) {
        // A different address each time: the lock is per account, not per IP.
        const r = await attemptPasswordLogin(
          { email, password: "wrong-password-x" },
          fromIp(`198.18.${i}.${(suffix % 200) + 1}`),
        );
        reasons.push(r.ok ? "ok" : r.reason);
      }
      return reasons;
    };
    const realTrail = await trail(member.email);
    const ghostTrail = await trail(ghost);
    expect(
      `${threshold} failures from different addresses lock the account`,
      realTrail[threshold - 1] === "locked" && realTrail.slice(0, -1).every((r) => r === "invalid"),
      realTrail.join(","),
    );
    expect(
      "a non-existent account gives the identical sequence (no existence leak)",
      ghostTrail.join(",") === realTrail.join(","),
      ghostTrail.join(","),
    );
    const whileLocked = await attemptPasswordLogin(
      { email: member.email, password },
      fromIp("198.18.250.1"),
    );
    expect("the right password is refused while locked", !whileLocked.ok && whileLocked.reason === "locked");
    const lockAudit = await prisma.auditLog.count({
      where: { teamId: team.id, userId: member.id, action: "USER_ACCOUNT_LOCKED" },
    });
    expect("the lock is audited in the member's team", lockAudit === 1, `${lockAudit} rows`);

    try {
      await unlockMember(
        { userId: member.id, teamId: team.id, rank: roleBy("Operator").rank },
        membership.id,
      );
      bad("unlocking oneself / an equal rank refused", "it was ALLOWED");
    } catch {
      ok("a member cannot unlock someone at their own rank");
    }
    await unlockMember({ userId: owner.id, teamId: team.id, rank: ownerRole.rank }, membership.id);
    const afterUnlock = await attemptPasswordLogin(
      { email: member.email, password },
      fromIp("198.18.251.1"),
    );
    expect("an Owner's unlock lets the right password in", afterUnlock.ok);
    expect(
      "the unlock is audited",
      (await prisma.auditLog.count({
        where: { teamId: team.id, action: "USER_ACCOUNT_UNLOCKED" },
      })) === 1,
    );

    // ── Sign-in reservation ─────────────────────────────────────────────
    console.log("\nSign-in reservation (parallel attempts)");
    {
      const tail = (suffix % 200) + 1;
      const raceEmail = `access-race-${suffix}@test.local`;
      cleanupEmails.push(raceEmail);
      await prisma.user.create({
        data: { email: raceEmail, name: "Race", passwordHash: await hashPassword(password) },
      });
      const burst = await Promise.all(
        Array.from({ length: threshold * 3 }, (_, i) =>
          attemptPasswordLogin({ email: raceEmail, password: "wrong-password-x" }, fromIp(`198.20.${i}.${tail}`)),
        ),
      );
      const reasons = burst.map((r) => (r.ok ? "ok" : r.reason));
      const invalid = reasons.filter((r) => r === "invalid").length;
      expect(
        `${threshold * 3} parallel guesses: only ${threshold} reach the password check, the rest are refused as locked`,
        invalid === threshold - 1 && reasons.filter((r) => r === "locked").length === threshold * 2 + 1,
        reasons.join(","),
      );
      const afterBurst = await attemptPasswordLogin({ email: raceEmail, password }, fromIp(`198.20.250.${tail}`));
      expect("the right password is refused after the burst", !afterBurst.ok && afterBurst.reason === "locked");
      expect(
        "the burst lock is audited once",
        (await prisma.auditLog.count({ where: { action: "USER_ACCOUNT_LOCKED", metadata: { path: ["email"], equals: raceEmail } } })) === 1,
      );

      const ghosts = Array.from({ length: 40 }, (_, i) => `access-spray-${i}-${suffix}@test.local`);
      cleanupEmails.push(...ghosts);
      const sprayIp = `198.21.0.${tail}`;
      cleanupKeys.push(`zenstier:rl:login:ip:${sprayIp}`);
      const spray = await Promise.all(
        ghosts.map((email) => attemptPasswordLogin({ email, password: "wrong-password-x" }, fromIp(sprayIp))),
      );
      const passedIp = spray.filter((r) => !r.ok && r.reason !== "rate_limited").length;
      expect(
        `40 parallel guesses from one address at 40 accounts: exactly 20 get through (${passedIp})`,
        passedIp === 20,
      );

      const busyIp = `198.21.1.${tail}`;
      cleanupKeys.push(`zenstier:rl:login:ip:${busyIp}`);
      let allOk = true;
      for (let i = 0; i < 25; i++) {
        const r = await attemptPasswordLogin({ email: member.email, password }, fromIp(busyIp));
        allOk &&= r.ok;
      }
      expect("25 successful sign-ins from one address are never rate-limited (refunded)", allOk);

      // No trusted proxy: the address is whatever the client wrote, so a
      // changing header must still hit the shared unverified bucket.
      const originalUnverified = env.LOGIN_UNVERIFIED_LIMIT;
      cleanupKeys.push("zenstier:rl:login:unverified");
      await redis().del("zenstier:rl:login:unverified");
      env.TRUSTED_PROXIES = "";
      env.LOGIN_UNVERIFIED_LIMIT = 5;
      try {
        const spoofed: string[] = [];
        for (let i = 0; i < 8; i++) {
          const email = `access-spoof-${i}-${suffix}@test.local`;
          cleanupEmails.push(email);
          cleanupKeys.push(`zenstier:rl:login:ip:198.22.${i}.${tail}`);
          const r = await attemptPasswordLogin({ email, password: "wrong-password-x" }, fromIp(`198.22.${i}.${tail}`));
          spoofed.push(r.ok ? "ok" : r.reason);
        }
        expect(
          "without a trusted proxy, a new X-Forwarded-For per guess still hits the shared limit",
          spoofed.slice(0, 5).every((r) => r === "invalid") && spoofed.slice(5).every((r) => r === "rate_limited"),
          spoofed.join(","),
        );
        env.TRUSTED_PROXIES = "1";
        const email = `access-spoof-trusted-${suffix}@test.local`;
        cleanupEmails.push(email);
        cleanupKeys.push(`zenstier:rl:login:ip:198.22.100.${tail}`);
        const trusted = await attemptPasswordLogin({ email, password: "wrong-password-x" }, fromIp(`198.22.100.${tail}`));
        expect("a verified address is not charged to the unverified bucket", !trusted.ok && trusted.reason === "invalid");
      } finally {
        env.TRUSTED_PROXIES = "1";
        env.LOGIN_UNVERIFIED_LIMIT = originalUnverified;
      }
    }

    // ── Two-factor codes work once ──────────────────────────────────────
    console.log("\nTwo-factor codes work once");
    {
      const setup = await beginTotpSetup(owner.id, owner.email);
      const step = currentCounter();
      const recovery = await confirmTotpSetup(owner.id, generateCode(setup.secret, step - 1));
      const login = (totp: string, n: number) =>
        attemptPasswordLogin({ email: owner.email, password, totp }, fromIp(`198.19.${n}.${(suffix % 200) + 1}`));

      const confirmed = await login(generateCode(setup.secret, step - 1), 1);
      expect("the code that confirmed setup cannot then sign in", !confirmed.ok);

      const code = generateCode(setup.secret, step);
      expect("a fresh code signs in", (await login(code, 2)).ok);
      expect("the same code a second time is refused", !(await login(code, 3)).ok);
      expect(
        "an older neighbouring code is refused once a newer one was used",
        !(await verifySecondFactor(owner.id, generateCode(setup.secret, step - 1))),
      );

      const next = generateCode(setup.secret, step + 1);
      const parallel = await Promise.all(
        Array.from({ length: 6 }, () => verifySecondFactor(owner.id, next)),
      );
      expect(
        `the same code sent 6 times in parallel passes once (${parallel.filter(Boolean).length})`,
        parallel.filter(Boolean).length === 1,
      );
      expect(
        "the Telegram step-up check shares the spent step",
        (await verifyFreshTotp(owner.id, next)) === "invalid",
      );
      expect(
        "the step-up check refuses accounts without 2FA",
        (await verifyFreshTotp(member.id, "123456")) === "not_enrolled",
      );

      const rc = recovery[0]!;
      const twice = await Promise.all([verifySecondFactor(owner.id, rc), verifySecondFactor(owner.id, rc)]);
      expect(
        `a recovery code used twice at once works once (${twice.filter(Boolean).length})`,
        twice.filter(Boolean).length === 1,
      );
      expect("and not again later", !(await verifySecondFactor(owner.id, rc)));
      const both = await Promise.all([verifySecondFactor(owner.id, recovery[1]!), verifySecondFactor(owner.id, recovery[2]!)]);
      const left = (await prisma.user.findUniqueOrThrow({ where: { id: owner.id } })).totpBackupCodes.length;
      expect(
        `two different recovery codes at once both work and both are spent (${left} left)`,
        both.every(Boolean) && left === recovery.length - 3,
      );
      expect(
        "recovery codes are not accepted by the step-up check",
        (await verifyFreshTotp(owner.id, recovery[3]!)) === "invalid",
      );
      await redis().del(`zenstier:lock:login:${owner.email}`, `zenstier:rl:login:acct:${owner.email}`);
    }

    // ── Two-factor secrets at rest, and turning 2FA off ────────────────
    console.log("\nTwo-factor secrets at rest");
    {
      const stored = async (id: string) =>
        (await prisma.user.findUniqueOrThrow({ where: { id }, select: { totpSecret: true } })).totpSecret ?? "";
      const ownerStored = await stored(owner.id);
      expect("a new TOTP secret is stored sealed, never in clear", ownerStored.startsWith("v1:") && !ownerStored.includes("="));

      // A secret written before sealing existed, in clear.
      const legacy = "JBSWY3DPEHPK3PXP";
      await prisma.user.update({
        where: { id: member.id },
        data: { totpSecret: legacy, totpEnabled: true, totpLastStep: null, totpBackupCodes: [] },
      });
      const step = currentCounter();
      expect("a clear legacy secret still verifies", await verifySecondFactor(member.id, generateCode(legacy, step)));
      const resealed = await stored(member.id);
      expect("and is sealed by that first use", resealed.startsWith("v1:"));

      await prisma.user.update({ where: { id: member.id }, data: { totpSecret: legacy } });
      const swept = await sealLegacyTotpSecrets();
      expect(`totp:seal seals the remaining clear secrets (${swept.sealed})`, swept.sealed >= 1 && (await stored(member.id)).startsWith("v1:"));
      expect("a sealed secret still verifies", await verifySecondFactor(member.id, generateCode(legacy, step + 1)));

      console.log("\nTurning 2FA off");
      await redis().del(`zenstier:rl:totp-disable:${member.id}`);
      // Codes are only valid within a step of now, and each step once: start
      // from a clean slate so the current code is usable below.
      await prisma.user.update({ where: { id: member.id }, data: { totpLastStep: null } });
      const now = () => generateCode(legacy, currentCounter());
      const disable = async (input: { code: string; password?: string }) => {
        try {
          await disableTotp(member.id, input);
          return "ok";
        } catch (err) {
          return err instanceof TotpError ? err.message : String(err);
        }
      };
      expect(
        "a valid code without the password is refused",
        (await disable({ code: now() })) !== "ok",
      );
      expect(
        "the password with a wrong code is refused",
        (await disable({ code: "000000", password })) !== "ok",
      );
      for (let i = 0; i < 3; i++) await disable({ code: "000000", password: "nope" });
      const limited = await disable({ code: now(), password });
      expect("the sixth attempt is rate-limited even with the right password and code", /Too many/.test(limited), limited);
      await redis().del(`zenstier:rl:totp-disable:${member.id}`);
      expect(
        "password and a fresh code turn it off",
        (await disable({ code: now(), password })) === "ok",
      );
      const off = await prisma.user.findUniqueOrThrow({ where: { id: member.id } });
      expect("and the secret is gone", !off.totpEnabled && off.totpSecret === null);
      await redis().del(`zenstier:rl:totp-disable:${member.id}`);
    }

    // ── Step-up for sensitive actions ──────────────────────────────────
    console.log("\nStep-up");
    {
      await prisma.user.update({ where: { id: owner.id }, data: { totpLastStep: null } });
      await redis().del(`zenstier:rl:step-up:${owner.id}`);
      const secret = openTotpSecret((await prisma.user.findUniqueOrThrow({ where: { id: owner.id } })).totpSecret!)!;
      const stepCode = generateCode(secret, currentCounter());
      const fresh = await issueStepUpGrant(owner.id, stepCode);
      expect("a current authenticator code issues a grant", fresh.result === "ok" && Boolean(fresh.grant));
      expect("the grant is valid for that account", await isStepUpGrantValid(owner.id, fresh.grant));
      expect("but not for anyone else", !(await isStepUpGrantValid(member.id, fresh.grant)));
      const [payload, sig] = fresh.grant!.split(".");
      const forged = Buffer.from(JSON.stringify({ u: owner.id, v: 0, e: Date.now() + 3_600_000 })).toString("base64url");
      expect("a forged payload with the old signature is refused", !(await isStepUpGrantValid(owner.id, `${forged}.${sig}`)));
      expect("a truncated signature is refused", !(await isStepUpGrantValid(owner.id, `${payload}.${sig!.slice(0, 10)}`)));
      const version = (await currentSessionVersion(owner.id))!;
      expect(
        "a grant expires after 10 minutes",
        checkStepUpGrant(fresh.grant, owner.id, version, Date.now() + STEP_UP_TTL_MS - 1000) &&
          !checkStepUpGrant(fresh.grant, owner.id, version, Date.now() + STEP_UP_TTL_MS + 1000),
      );
      expect(
        "a grant claiming a longer life is refused",
        !checkStepUpGrant(encodeStepUpGrant(owner.id, version, Date.now() + 3_600_000), owner.id, version),
      );
      expect(
        "the same code cannot be used for a second grant",
        (await issueStepUpGrant(owner.id, stepCode)).result === "invalid",
      );
      expect(
        "an account without 2FA cannot step up",
        (await issueStepUpGrant(member.id, "123456")).result === "not_enrolled",
      );
      // Two attempts so far; four wrong ones use up the six.
      for (let i = 0; i < 4; i++) await issueStepUpGrant(owner.id, "000000");
      expect(
        "wrong codes are rate-limited (6 per 15 minutes)",
        (await issueStepUpGrant(owner.id, generateCode(secret, currentCounter() + 1))).result === "rate_limited",
      );
      await revokeAllSessions(owner.id, "10.1.2.3");
      expect("sign out everywhere voids the grant", !(await isStepUpGrantValid(owner.id, fresh.grant)));
      expect(
        "a step-up is audited",
        (await prisma.auditLog.count({ where: { userId: owner.id, action: "USER_STEP_UP" } })) === 1,
      );
      await redis().del(`zenstier:rl:step-up:${owner.id}`, `zenstier:rl:step-up:${member.id}`);

      // The gate itself runs in Server Actions, which need a request; check
      // that every sensitive action still calls it, so a refactor cannot drop
      // one silently.
      const { readFileSync } = await import("node:fs");
      const gated: Record<string, string[]> = {
        "src/app/_actions/approvals.ts": ["approveRequestAction", "rejectRequestAction", "updateApprovalPolicyAction"],
        "src/app/_actions/api-tokens.ts": ["createApiTokenAction"],
        "src/app/_actions/access.ts": ["updateTeamIpPolicyAction"],
        "src/app/_actions/teams.ts": [
          "inviteMemberAction",
          "changeMemberRoleAction",
          "createRoleAction",
          "updateRolePermissionsAction",
          "updateRoleAllowlistAction",
          "deleteRoleAction",
        ],
      };
      const missing: string[] = [];
      for (const [file, fns] of Object.entries(gated)) {
        const src = readFileSync(file, "utf8");
        for (const fn of fns) {
          const start = src.indexOf(`export async function ${fn}(`);
          const next = src.indexOf("export async function ", start + 1);
          const body = src.slice(start, next === -1 ? undefined : next);
          if (start === -1 || !body.includes("await requireStepUp(ctx.user.id)")) missing.push(fn);
        }
      }
      expect("every sensitive Server Action calls requireStepUp", missing.length === 0, missing.join(", "));
    }

    // ── Second factor after SSO ────────────────────────────────────────
    console.log("\nSecond factor after SSO");
    {
      // revokeAllSessions above bumped the owner's version; start clean.
      await prisma.user.update({ where: { id: owner.id }, data: { totpLastStep: null } });
      const jwt = (args: { token?: Record<string, unknown>; user?: { id: string }; account?: { provider: string } }) =>
        sessionJwt({ token: {}, ...args });
      const session = (token: Record<string, unknown>) =>
        sessionFromToken<{ user: { id: string }; mfaPending?: { userId: string; nonce: string } }>(
          { user: { id: "" } },
          token,
        );
      const oidc = { provider: "oidc" };
      const creds = { provider: "credentials" };

      const pwToken = await jwt({ user: { id: owner.id }, account: creds });
      expect("a password sign-in (2FA checked in authorize) is not held", pwToken !== null && !("mfa" in pwToken));
      const plain = await jwt({ user: { id: member.id }, account: oidc });
      expect("an SSO sign-in without 2FA is not held", plain !== null && !("mfa" in plain));

      const held = (await jwt({ user: { id: owner.id }, account: oidc }))!;
      const nonce = held.mfa as string;
      expect("an SSO sign-in for an account with 2FA is held pending", typeof nonce === "string" && nonce.length > 10);
      const pendingSession = session(held);
      expect(
        "a pending session carries no user id (every auth check treats it as signed out)",
        !pendingSession.user.id && pendingSession.mfaPending?.userId === owner.id,
      );
      const stillHeld = (await jwt({ token: { ...held } }))!;
      expect("it stays pending on later requests", stillHeld.mfa === nonce);

      const secret = openTotpSecret((await prisma.user.findUniqueOrThrow({ where: { id: owner.id } })).totpSecret!)!;
      const address = clientAddress(fromIp(`198.23.0.${(suffix % 200) + 1}`));
      expect(
        "a wrong code does not release it",
        (await completeSsoSecondFactor(owner.id, nonce, "000000", address)) === "invalid" &&
          !(await isSsoSecondFactorDone(owner.id, nonce)),
      );
      expect(
        "a current code releases it",
        (await completeSsoSecondFactor(owner.id, nonce, generateCode(secret, currentCounter()), address)) === "ok",
      );
      expect("the marker is bound to the account", !(await isSsoSecondFactorDone(member.id, nonce)));
      const released = (await jwt({ token: { ...held } }))!;
      expect("the next request is no longer pending", released !== null && !("mfa" in released));
      const fullSession = session(released);
      expect("and the session carries the user id again", fullSession.user.id === owner.id && !fullSession.mfaPending);
      const other = (await jwt({ user: { id: owner.id }, account: oidc }))!;
      expect("a new SSO sign-in is held again (a new nonce)", typeof other.mfa === "string" && other.mfa !== nonce);
      await redis().del(`zenstier:mfa:sso:${nonce}`, `zenstier:rl:login:acct:${owner.email}`);
    }

    // ── Sessions ────────────────────────────────────────────────────────
    console.log("\nSessions");
    const before = await currentSessionVersion(member.id);
    await revokeAllSessions(member.id, "10.1.2.3");
    const after = await currentSessionVersion(member.id);
    expect(
      "sign out everywhere bumps the session version (older JWTs are refused)",
      before !== null && after === before + 1,
    );

    // ── Break-glass ─────────────────────────────────────────────────────
    console.log("\nBreak-glass");
    const reset = await resetTeamIpPolicy(team.slug);
    expect("access:reset reports the previous list", reset.previous.allowlist.join(",") === "10.0.0.0/8");
    expect("access:reset clears the lists", (await teamRow()).ipAllowlist.length === 0);
    expect("after the reset any address works again", await dashboardAllowed("198.51.100.1"));
    expect(
      "the reset is audited",
      (await prisma.auditLog.count({
        where: { teamId: team.id, action: "TEAM_IP_POLICY_RESET" },
      })) === 1,
    );
  } finally {
    env.TRUSTED_PROXIES = originalProxies;
    env.BLOCKED_IPS = originalBlocked;
    const emails = [member.email, owner.email, `access-nobody-${suffix}@test.local`, ...cleanupEmails];
    await redis().del(
      ...emails.flatMap((e) => [`zenstier:lock:login:${e}`, `zenstier:rl:login:acct:${e}`]),
      ...cleanupKeys,
    );
    await prisma.user.deleteMany({ where: { email: { in: cleanupEmails } } });
    await prisma.team.delete({ where: { id: team.id } });
    await prisma.user.deleteMany({ where: { id: { in: [owner.id, member.id] } } });
  }

  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await prisma.$disconnect();
  redis().disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
