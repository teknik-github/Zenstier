/**
 * Maintenance window suite.
 *
 * Drives the real services (alert evaluation, event alerts, schedule runner,
 * rollout driver, window CRUD) against the configured database and Redis,
 * with time passed in explicitly so a 30-minute window takes no time. MQTT
 * publishes are captured by a stand-in publish client installed before the
 * publisher module loads, so devices can be ONLINE without a broker and no
 * message leaves the process. Agent releases come from a throwaway directory.
 *
 * Proves: threshold, OFFLINE and event alerts are held back (and recorded)
 * on devices in a window with suppressAlerts, fire once after the window if
 * still true, never double-fire, never fire when the breach clears inside
 * the window, and queue no AI investigation while held; windows without
 * suppressAlerts, disabled windows and devices outside the scope fire as
 * usual; maintenance-only schedules (command and patch) run only on targets
 * in a window and are skipped and recorded otherwise; maintenance-only
 * rollouts hold devices outside a window and resume inside one, without
 * interrupting sent updates; ids from another team are refused; the
 * permission is granted to Owner/Admin only and every action checks it;
 * every change is audited.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

let passed = 0;
let failed = 0;
function expect(name: string, condition: boolean, detail = "") {
  if (condition) {
    passed++;
    console.log(`  ✓ ${name}`);
  } else {
    failed++;
    console.log(`  ✗ ${name} — ${detail || "condition was false"}`);
  }
}
async function mustThrow(name: string, fn: () => Promise<unknown>, match?: RegExp) {
  try {
    await fn();
    expect(name, false, "was ALLOWED");
  } catch (err) {
    const msg = (err as Error).message;
    expect(`${name} — refused (${msg.slice(0, 80)})`, match ? match.test(msg) : true, msg);
  }
}

// Stand-in for the MQTT publish client (see infrastructure/mqtt/publisher.ts).
const published: { topic: string; payload: string }[] = [];
(globalThis as unknown as { __zenstierPublisher: unknown }).__zenstierPublisher = {
  publish(topic: string, payload: string, _opts: unknown, cb: (err?: Error) => void) {
    published.push({ topic, payload });
    cb();
  },
};

const ARCH = "maintverify";
const releasesDir = mkdtempSync(path.join(tmpdir(), "zs-maint-releases-"));
{
  const binary = Buffer.from("not really an agent binary\n");
  writeFileSync(path.join(releasesDir, `zenstier-linux-${ARCH}`), binary);
  writeFileSync(
    path.join(releasesDir, `zenstier-linux-${ARCH}.release.json`),
    JSON.stringify({ version: "9.9.9", arch: ARCH, sha256: "a".repeat(64), size: binary.length, signature: "stub" }),
  );
}

const MIN = 60_000;

async function main() {
  await import("dotenv/config");
  process.env.AGENT_RELEASES_DIR = releasesDir;
  process.env.AI_API_KEY = "stub-key-never-called";
  process.env.AI_BASE_URL = "http://127.0.0.1:9/v1";
  process.env.AI_INVESTIGATION_COOLDOWN_MIN = "1";
  process.env.COMMAND_RATE_LIMIT_PER_MINUTE = "1000";

  const { prisma } = await import("../src/server/infrastructure/db/prisma");
  // A running worker's stale-device reaper marks this suite's simulated
  // devices offline (they never send a heartbeat), so dispatches fail.
  const { readWorkerHeartbeat } = await import("../src/server/modules/metrics/worker-heartbeat");
  if (await readWorkerHeartbeat()) {
    console.error("A Zenstier worker is running against this database. Stop it first: its reaper marks this suite's simulated devices offline.");
    process.exit(2);
  }
  const { hashPassword } = await import("../src/server/modules/auth/password");
  const { createTeam } = await import("../src/server/modules/teams/team.service");
  const { evaluateAlerts, fireDeviceEventAlert } = await import("../src/server/modules/alerts/alert.service");
  const { runDueSchedules } = await import("../src/server/modules/schedules/schedule.service");
  const { createRollout } = await import("../src/server/modules/rollouts/rollout.service");
  const { advanceRollouts } = await import("../src/server/modules/rollouts/rollout.driver");
  const m = await import("../src/server/modules/maintenance/maintenance.service");
  const { auditDetail } = await import("../src/lib/audit-descriptions");

  const suffix = Date.now();
  const T0 = new Date(Math.floor(Date.now() / MIN) * MIN);
  const at = (minutes: number) => new Date(T0.getTime() + minutes * MIN);

  const mkUser = (tag: string) =>
    hashPassword("not-a-real-password").then((passwordHash) =>
      prisma.user.create({ data: { email: `mw-${tag}-${suffix}@test.local`, name: `MW ${tag}`, passwordHash } }),
    );
  const owner = await mkUser("owner");
  const operator = await mkUser("operator");
  const ownerB = await mkUser("owner-b");
  const teamA = await createTeam(owner.id, `MW Test A ${suffix}`);
  const teamB = await createTeam(ownerB.id, `MW Test B ${suffix}`);
  const rolesA = await prisma.role.findMany({ where: { teamId: teamA.id } });
  const role = (name: string) => rolesA.find((r) => r.name === name)!;
  await prisma.teamMember.create({ data: { teamId: teamA.id, userId: operator.id, roleId: role("Operator").id } });
  const A = { userId: owner.id, teamId: teamA.id };
  const B = { userId: ownerB.id, teamId: teamB.id };

  const g1 = await prisma.deviceGroup.create({ data: { userId: owner.id, teamId: teamA.id, name: `g1-${suffix}` } });
  const g2 = await prisma.deviceGroup.create({ data: { userId: owner.id, teamId: teamA.id, name: `g2-${suffix}` } });
  const mkDevice = (name: string, extra: Record<string, unknown> = {}, teamId = teamA.id, userId = owner.id) =>
    prisma.device.create({
      data: {
        userId,
        teamId,
        deviceId: `mw-${name}-${suffix}`,
        name: `${name}-${suffix}`,
        status: "ONLINE",
        osName: "Ubuntu",
        arch: ARCH,
        agentVersion: "1.0.0",
        ...extra,
      },
    });
  const d1 = await mkDevice("a-d1", { groupId: g1.id }); // in W1
  const d2 = await mkDevice("b-d2", { groupId: g1.id }); // same group, outside
  const d3 = await mkDevice("c-d3"); // window without suppression
  const d4 = await mkDevice("d-d4", { groupId: g2.id, status: "OFFLINE" }); // comes back inside the window
  const d5 = await mkDevice("e-d5", { status: "OFFLINE" }); // offline, no window
  const d6 = await mkDevice("f-d6", { groupId: g2.id, status: "OFFLINE" }); // offline through the window
  const dB = await mkDevice("g-b", {}, teamB.id, ownerB.id);

  const fired = (ruleId: string, device?: { name: string }) =>
    prisma.auditLog
      .findMany({ where: { action: "ALERT_FIRED", targetId: ruleId } })
      .then((rows) => rows.filter((r) => !device || (r.metadata as { device?: string })?.device === device.name).length);
  const investigations = (ruleId: string, deviceId: string) =>
    prisma.aiInvestigation.count({ where: { ruleId, deviceId } });
  const state = (ruleId: string, deviceId: string) =>
    prisma.alertRuleState.findUnique({ where: { ruleId_deviceId: { ruleId, deviceId } } });

  // ── windows ──
  console.log("\nWindows");
  const W1 = await m.createWindow(
    A,
    { name: `W1 ${suffix}`, scope: "DEVICES", devicePublicIds: [d1.deviceId], kind: "ONE_OFF", startsAt: at(-1), endsAt: at(30) },
    T0,
  );
  expect("W1 stores the internal device id, resolved within the team", W1.deviceIds.length === 1 && W1.deviceIds[0] === d1.id);
  expect("windows hold back alerts by default", W1.suppressAlerts === true);
  const W2 = await m.createWindow(
    A,
    { name: `W2 ${suffix}`, scope: "GROUPS", groupIds: [g2.id], kind: "RECURRING", cron: `${T0.getUTCMinutes()} ${T0.getUTCHours()} * * *`, durationMinutes: 30 },
    T0,
  );
  const W3 = await m.createWindow(
    A,
    { name: `W3 ${suffix}`, scope: "DEVICES", devicePublicIds: [d3.deviceId], kind: "ONE_OFF", startsAt: at(-1), endsAt: at(30), suppressAlerts: false },
    T0,
  );
  const W4 = await m.createWindow(A, { name: `W4 ${suffix}`, scope: "ALL", kind: "ONE_OFF", startsAt: at(-1), endsAt: at(30) }, T0);
  await m.setWindowEnabled(A, W4.id, false);

  const lookup = new m.MaintenanceLookup(at(5));
  expect("d1 is in maintenance at T0+5", (await lookup.active(teamA.id, d1)).map((a) => a.window.id).join() === W1.id);
  expect("d2 (same group, not listed) is not", (await lookup.active(teamA.id, d2)).length === 0);
  expect("d4 is in the recurring group window", (await lookup.active(teamA.id, d4)).map((a) => a.window.id).join() === W2.id);
  expect("the disabled all-devices window applies to nobody", (await lookup.active(teamA.id, d5)).length === 0);
  expect("W3 is open for d3 but does not suppress", (await lookup.active(teamA.id, d3)).length === 1 && (await lookup.suppressing(teamA.id, d3)) === null);
  const byDevice = await m.maintenanceByDevice(teamA.id, [d1, d2, d3, d4], at(5));
  expect("maintenanceByDevice reports the end of the open occurrence", byDevice.get(d1.id)?.[0]?.occurrence.end.getTime() === at(30).getTime());

  // ── threshold alerts ──
  console.log("\nThreshold alert held back, fires once after the window");
  const disk = await prisma.alertRule.create({
    data: { teamId: teamA.id, userId: owner.id, name: `disk ${suffix}`, metric: "DISK", threshold: 80, forMinutes: 5, aiInvestigate: true, aiRunAsUserId: owner.id },
  });
  await prisma.deviceMetric.createMany({
    data: [d1, d2, d3, d4, d5, d6].map((d) => ({ deviceId: d.id, diskPercent: d.id === d1.id || d.id === d2.id ? 95 : 10 })),
  });
  await evaluateAlerts(at(0));
  await evaluateAlerts(at(6));
  let s1 = await state(disk.id, d1.id);
  expect("d1's breach is held: state stays OK, dwell kept, suppressedAt set", s1?.state === "OK" && s1.since?.getTime() === at(0).getTime() && s1.suppressedAt !== null, JSON.stringify(s1));
  expect("no ALERT_FIRED for d1 while held", (await fired(disk.id, d1)) === 0);
  expect("no AI investigation queued for d1 while held", (await investigations(disk.id, d1.id)) === 0);
  expect("d2 (outside the window) fires normally", (await fired(disk.id, d2)) === 1 && (await state(disk.id, d2.id))?.state === "FIRING");
  expect("d2's firing queues an investigation", (await investigations(disk.id, d2.id)) === 1);
  let supp = await prisma.maintenanceSuppression.findFirst({ where: { windowId: W1.id, ruleId: disk.id, deviceId: d1.id } });
  expect("the held firing is recorded once", supp?.count === 1 && supp.windowName === W1.name, JSON.stringify(supp));
  expect("and audited once (ALERT_SUPPRESSED)", (await prisma.auditLog.count({ where: { action: "ALERT_SUPPRESSED", targetId: disk.id } })) === 1);
  await evaluateAlerts(at(10));
  await evaluateAlerts(at(20));
  supp = await prisma.maintenanceSuppression.findFirst({ where: { windowId: W1.id, ruleId: disk.id, deviceId: d1.id } });
  expect("re-evaluating the same breach does not count it again, lastAt moves", supp?.count === 1 && supp.lastAt.getTime() === at(20).getTime());
  expect("still no audit flood", (await prisma.auditLog.count({ where: { action: "ALERT_SUPPRESSED", targetId: disk.id } })) === 1);
  await evaluateAlerts(at(30)); // window end is exclusive
  s1 = await state(disk.id, d1.id);
  expect("at the window's end the still-true breach fires", s1?.state === "FIRING" && s1.firedAt?.getTime() === at(30).getTime() && s1.suppressedAt === null);
  expect("exactly one ALERT_FIRED for d1", (await fired(disk.id, d1)) === 1);
  expect("and its investigation is recorded now", (await investigations(disk.id, d1.id)) === 1);
  await evaluateAlerts(at(31));
  await evaluateAlerts(at(40));
  expect("no double fire afterwards", (await fired(disk.id, d1)) === 1 && (await investigations(disk.id, d1.id)) === 1);
  expect("d2 did not fire twice either", (await fired(disk.id, d2)) === 1);

  console.log("\nWindow without suppression, OFFLINE rule");
  const mem = await prisma.alertRule.create({
    data: { teamId: teamA.id, userId: owner.id, name: `mem ${suffix}`, metric: "MEMORY", threshold: 90, forMinutes: 0 },
  });
  await prisma.deviceMetric.create({ data: { deviceId: d3.id, memPercent: 99, recordedAt: new Date(Date.now() + 1000) } });
  const offline = await prisma.alertRule.create({
    data: { teamId: teamA.id, userId: owner.id, name: `offline ${suffix}`, metric: "OFFLINE", threshold: 0, forMinutes: 0, aiInvestigate: true, aiRunAsUserId: owner.id },
  });
  await evaluateAlerts(at(2));
  expect("a window with suppressAlerts off does not hold alerts back", (await fired(mem.id, d3)) === 1);
  expect("OFFLINE: d5 (no window) fires", (await fired(offline.id, d5)) === 1);
  expect("OFFLINE: d4 and d6 (group window) are held", (await fired(offline.id, d4)) === 0 && (await fired(offline.id, d6)) === 0);
  expect("OFFLINE: nothing queued for held devices", (await investigations(offline.id, d4.id)) + (await investigations(offline.id, d6.id)) === 0);
  await prisma.device.update({ where: { id: d4.id }, data: { status: "ONLINE" } });
  await evaluateAlerts(at(10));
  const s4 = await state(offline.id, d4.id);
  expect("d4 back online inside the window: breach cleared, record reset", s4?.state === "OK" && s4.since === null && s4.suppressedAt === null);
  await evaluateAlerts(at(30));
  await evaluateAlerts(at(35));
  expect("d4 never fires (its breach cleared inside the window)", (await fired(offline.id, d4)) === 0);
  expect("d6 (still offline) fires once after the window", (await fired(offline.id, d6)) === 1 && (await investigations(offline.id, d6.id)) === 1);
  expect("d5 fired exactly once overall", (await fired(offline.id, d5)) === 1);
  const offSupp = await prisma.maintenanceSuppression.findMany({ where: { ruleId: offline.id } });
  expect("held OFFLINE firings are recorded per device under W2", offSupp.length === 2 && offSupp.every((s) => s.windowId === W2.id && s.count === 1));

  // ── event alerts ──
  console.log("\nEvent alerts (fireDeviceEventAlert, shared by every event metric)");
  const ev = await prisma.alertRule.create({
    data: { teamId: teamA.id, userId: owner.id, name: `new ip ${suffix}`, metric: "NEW_DEVICE_IP", threshold: 0, forMinutes: 0, aiInvestigate: true, aiRunAsUserId: owner.id },
  });
  const event = (d: { id: string; name: string }, minutes: number, key = "198.51.100.7") =>
    fireDeviceEventAlert({ teamId: teamA.id, metric: "NEW_DEVICE_IP", device: d, detail: `${d.name} connected from ${key}`, dedupeKey: key, at: at(minutes) });
  expect("d1 in a window: the event fires nothing", (await event(d1, 5)) === 0);
  expect("a second event is held too", (await event(d1, 6, "198.51.100.8")) === 0);
  const evSupp = await prisma.maintenanceSuppression.findFirst({ where: { ruleId: ev.id, deviceId: d1.id } });
  expect("each held event is counted", evSupp?.count === 2 && (evSupp.lastDetail ?? "").includes("198.51.100.8"), JSON.stringify(evSupp));
  expect("no investigation for held events", (await investigations(ev.id, d1.id)) === 0);
  expect("d2 (outside) fires normally", (await event(d2, 5)) === 1);
  expect("after the window the same event fires (the dedupe slot was not used)", (await event(d1, 31)) === 1);
  expect("and its investigation is recorded", (await investigations(ev.id, d1.id)) === 1);

  // ── schedules ──
  console.log("\nMaintenance-only schedules");
  const mkSchedule = (name: string, data: Record<string, unknown>, nextRunAt: Date) =>
    prisma.schedule.create({
      data: { teamId: teamA.id, userId: owner.id, name: `${name} ${suffix}`, command: "uptime", cron: "*/5 * * * *", nextRunAt, ...data },
    });
  const commandsOn = async (scheduleTag: string, deviceId: string) => {
    const batches = await prisma.commandBatch.findMany({ where: { teamId: teamA.id }, select: { id: true } });
    return prisma.command.count({ where: { deviceId, batchId: { in: batches.map((b) => b.id) }, command: scheduleTag } });
  };
  const sGroup = await mkSchedule("group", { groupId: g1.id, maintenanceOnly: true, command: "echo group-run" }, at(5));
  const sOut = await mkSchedule("outside", { deviceIds: [d2.deviceId], maintenanceOnly: true, command: "echo outside-run" }, at(5));
  await mkSchedule("plain", { deviceIds: [d2.deviceId], command: "echo plain-run" }, at(5));
  const pubBefore = published.length;
  await runDueSchedules(at(5));
  expect("group schedule ran only on the member inside a window", (await commandsOn("echo group-run", d1.id)) === 1 && (await commandsOn("echo group-run", d2.id)) === 0);
  const sg = await prisma.schedule.findUniqueOrThrow({ where: { id: sGroup.id } });
  expect("its status says how many were outside", (sg.lastStatus ?? "").includes("1 outside a maintenance window"), sg.lastStatus ?? "");
  const so = await prisma.schedule.findUniqueOrThrow({ where: { id: sOut.id } });
  expect("a schedule with no target in a window is skipped", (await commandsOn("echo outside-run", d2.id)) === 0 && (so.lastStatus ?? "").startsWith("skipped"), so.lastStatus ?? "");
  expect("the skip is audited (SCHEDULE_RUN_SKIPPED)", (await prisma.auditLog.count({ where: { action: "SCHEDULE_RUN_SKIPPED", targetId: sOut.id } })) === 1);
  expect("the missed run is not replayed: nextRunAt moved on", (so.nextRunAt?.getTime() ?? 0) > at(5).getTime() && so.runCount === 0);
  expect("a schedule without the flag runs as before", (await commandsOn("echo plain-run", d2.id)) === 1);
  expect("publishes went only to the dispatched devices", published.slice(pubBefore).length === 2);
  // A window opens for d2: the next due run goes ahead inside it.
  const W5 = await m.createWindow(
    A,
    { name: `W5 ${suffix}`, scope: "DEVICES", devicePublicIds: [d2.deviceId], kind: "ONE_OFF", startsAt: at(40), endsAt: at(60), suppressAlerts: false },
    T0,
  );
  await prisma.schedule.update({ where: { id: sOut.id }, data: { nextRunAt: at(45) } });
  await runDueSchedules(at(45));
  expect("inside d2's window the maintenance-only schedule runs", (await commandsOn("echo outside-run", d2.id)) === 1);

  console.log("\nMaintenance-only patch schedule");
  await prisma.deviceFacts.createMany({
    data: [d1, d2].map((d) => ({ deviceId: d.id, packageManager: "dpkg", collectedAt: new Date() })),
  });
  const sPatch = await mkSchedule("patch", { groupId: g1.id, maintenanceOnly: true, patchScope: "security", command: "Security updates" }, at(10));
  await runDueSchedules(at(10));
  const patchBatches = await prisma.commandBatch.findMany({ where: { teamId: teamA.id, patchScope: "security" }, select: { id: true } });
  const patched = await prisma.command.findMany({ where: { batchId: { in: patchBatches.map((b) => b.id) } }, select: { deviceId: true } });
  expect("the patch run went only to d1 (inside a window)", patched.length === 1 && patched[0]!.deviceId === d1.id, JSON.stringify(patched));
  expect("its status names the device left out", ((await prisma.schedule.findUniqueOrThrow({ where: { id: sPatch.id } })).lastStatus ?? "").includes("1 outside"));

  // ── rollouts ──
  console.log("\nMaintenance-only rollout");
  const rollout = await createRollout(A, {
    groupId: g1.id,
    canary: { count: 1 },
    waveSize: 10,
    waveIntervalMinutes: 0,
    failureThresholdPercent: 0,
    updateTimeoutMinutes: 120,
    soakMinutes: 0,
    maintenanceOnly: true,
  });
  const rdev = async (deviceId: string) =>
    prisma.agentRolloutDevice.findFirstOrThrow({ where: { rolloutId: rollout.id, deviceId } });
  await advanceRollouts(at(5));
  expect("the canary goes to d1, which is inside its window", (await rdev(d1.id)).state === "SENT");
  expect("d2 (outside) is held, not sent", (await rdev(d2.id)).state === "PENDING");
  await prisma.device.update({ where: { id: d1.id }, data: { agentVersion: "9.9.9" } });
  await advanceRollouts(at(6));
  await advanceRollouts(at(7));
  const r1 = await prisma.agentRollout.findUniqueOrThrow({ where: { id: rollout.id } });
  expect("with only held devices left the rollout waits instead of completing", r1.status === "RUNNING" && (await rdev(d1.id)).state === "SUCCEEDED" && (await rdev(d2.id)).state === "PENDING");
  await advanceRollouts(at(45)); // W5 open for d2
  expect("inside d2's window the next wave sends to it", (await rdev(d2.id)).state === "SENT");
  await prisma.device.update({ where: { id: d2.id }, data: { agentVersion: "9.9.9" } });
  await advanceRollouts(at(61)); // W5 closed: the sent update is still observed
  expect("an update sent inside the window completes after it closes", (await rdev(d2.id)).state === "SUCCEEDED");
  await advanceRollouts(at(62));
  expect("the rollout completes", (await prisma.agentRollout.findUniqueOrThrow({ where: { id: rollout.id } })).status === "COMPLETED");
  expect("update_agent was published exactly twice", published.filter((p) => p.payload.includes('"update_agent"')).length === 2);

  // ── isolation ──
  console.log("\nTeam isolation");
  await mustThrow("team B cannot edit team A's window", () =>
    m.updateWindow(B, W1.id, { name: "x", scope: "ALL", kind: "ONE_OFF", startsAt: at(0), endsAt: at(10) }, T0),
  );
  await mustThrow("team B cannot disable team A's window", () => m.setWindowEnabled(B, W1.id, false));
  await mustThrow("team B cannot delete team A's window", () => m.deleteWindow(B, W1.id));
  await mustThrow("team B cannot end team A's window", () => m.endWindowNow(B, W1.id, T0));
  await mustThrow("team B cannot scope a window to team A's group", () =>
    m.createWindow(B, { name: "x", scope: "GROUPS", groupIds: [g1.id], kind: "ONE_OFF", startsAt: at(0), endsAt: at(10) }, T0),
  );
  await mustThrow("team B cannot scope a window to team A's device", () =>
    m.createWindow(B, { name: "x", scope: "DEVICES", devicePublicIds: [d1.deviceId], kind: "ONE_OFF", startsAt: at(0), endsAt: at(10) }, T0),
  );
  await mustThrow("team B cannot start maintenance on team A's device", () => m.startMaintenanceNow(B, { devicePublicId: d1.deviceId }, 2));
  await mustThrow("team B cannot start maintenance on team A's group", () => m.startMaintenanceNow(B, { groupId: g1.id }, 2));
  await m.createWindow(A, { name: `A-all ${suffix}`, scope: "ALL", kind: "ONE_OFF", startsAt: at(90), endsAt: at(120) }, T0);
  const diskB = await prisma.alertRule.create({ data: { teamId: teamB.id, userId: ownerB.id, name: `disk B ${suffix}`, metric: "DISK", threshold: 80, forMinutes: 0 } });
  await prisma.deviceMetric.create({ data: { deviceId: dB.id, diskPercent: 97 } });
  await evaluateAlerts(at(95));
  expect("team A's all-devices window does not silence team B", (await fired(diskB.id, dB)) === 1);
  expect("while it does cover team A's devices", (await new m.MaintenanceLookup(at(95)).suppressing(teamA.id, d5)) !== null);
  expect("team A's suppressions are not listed for team B", (await m.listSuppressions(teamB.id)).length === 0);

  // ── validation, quick action ──
  console.log("\nValidation and quick action");
  await mustThrow("a one-off window over 14 days is refused", () =>
    m.createWindow(A, { name: "long", scope: "ALL", kind: "ONE_OFF", startsAt: at(0), endsAt: at(15 * 24 * 60) }, T0),
  );
  await mustThrow("a recurring duration over 24 hours is refused", () =>
    m.createWindow(A, { name: "long", scope: "ALL", kind: "RECURRING", cron: "0 2 * * *", durationMinutes: 1500 }, T0),
  );
  await mustThrow("an invalid cron is refused", () =>
    m.createWindow(A, { name: "bad", scope: "ALL", kind: "RECURRING", cron: "61 * * * *", durationMinutes: 60 }, T0),
  );
  await mustThrow("an empty group scope is refused", () =>
    m.createWindow(A, { name: "empty", scope: "GROUPS", groupIds: [], kind: "ONE_OFF", startsAt: at(0), endsAt: at(10) }, T0),
  );
  await mustThrow("a quick window only takes listed durations", () => m.startMaintenanceNow(A, { groupId: g2.id }, 3));
  const quick = await m.startMaintenanceNow(A, { groupId: g2.id }, 2, T0);
  expect(
    "start maintenance now on a group makes a 2h one-off window for that group",
    quick.scope === "GROUPS" && quick.groupIds.join() === g2.id && quick.endsAt!.getTime() - quick.startsAt!.getTime() === 2 * 3_600_000 && quick.suppressAlerts,
  );
  const quickDev = await m.startMaintenanceNow(A, { devicePublicId: d5.deviceId }, 1, T0);
  expect("and on a device, for that device", quickDev.scope === "DEVICES" && quickDev.deviceIds.join() === d5.id);
  await m.endWindowNow(A, quickDev.id, at(10));
  expect("ending it early closes it at once", (await new m.MaintenanceLookup(at(11)).active(teamA.id, d5)).length === 0);
  await m.updateWindow(A, W3.id, { name: `W3 renamed ${suffix}`, scope: "DEVICES", devicePublicIds: [d3.deviceId], kind: "ONE_OFF", startsAt: at(-1), endsAt: at(30), suppressAlerts: true }, T0);
  await m.deleteWindow(A, W5.id);
  const keptSupp = await prisma.maintenanceSuppression.count({ where: { ruleId: disk.id, deviceId: d1.id } });
  await m.deleteWindow(A, W1.id);
  expect(
    "deleting a window keeps its suppression record",
    (await prisma.maintenanceSuppression.count({ where: { ruleId: disk.id, deviceId: d1.id, windowId: null } })) === keptSupp && keptSupp === 1,
  );

  // ── permission ──
  console.log("\nPermission");
  const perms = (name: string) => role(name).permissions;
  expect("Owner and Admin hold maintenance:manage", perms("Owner").includes("maintenance:manage") && perms("Admin").includes("maintenance:manage"));
  expect("Operator and Viewer do not", !perms("Operator").includes("maintenance:manage") && !perms("Viewer").includes("maintenance:manage"));
  const grantSql = readFileSync(
    path.join("prisma/migrations/20261217120100_grant_maintenance_manage_to_system_roles/migration.sql"),
    "utf8",
  );
  await prisma.role.update({ where: { id: role("Admin").id }, data: { permissions: role("Admin").permissions.filter((p) => p !== "maintenance:manage") } });
  for (const stmt of grantSql.split(";").map((s) => s.replace(/--.*$/gm, "").trim()).filter(Boolean)) {
    await prisma.$executeRawUnsafe(stmt);
    await prisma.$executeRawUnsafe(stmt); // idempotent
  }
  const after = await prisma.role.findMany({ where: { teamId: teamA.id } });
  const got = (n: string) => after.find((r) => r.name === n)!.permissions.filter((p) => p === "maintenance:manage").length;
  expect("the grant migration restores it to Admin exactly once", got("Admin") === 1 && got("Owner") === 1);
  expect("and leaves Operator and Viewer alone", got("Operator") === 0 && got("Viewer") === 0);
  const actions = readFileSync("src/app/_actions/maintenance.ts", "utf8");
  const exported = [...actions.matchAll(/export async function (\w+)\([^]*?\{\n([^]*?)\n/g)];
  expect(
    `every maintenance Server Action checks maintenance:manage first (${exported.length})`,
    exported.length >= 4 && exported.every((x) => /requirePermission\("maintenance:manage"\)/.test(x[2] ?? "")),
    exported.map((x) => x[1]).join(", "),
  );

  // ── audit ──
  console.log("\nAudit");
  const audits = await prisma.auditLog.findMany({ where: { teamId: teamA.id, targetType: "maintenance_window" } });
  const count = (a: string) => audits.filter((x) => x.action === a).length;
  expect("creations are audited", count("MAINTENANCE_WINDOW_CREATED") === 8, String(count("MAINTENANCE_WINDOW_CREATED")));
  expect("updates (disable, edit, end early) are audited", count("MAINTENANCE_WINDOW_UPDATED") === 3, String(count("MAINTENANCE_WINDOW_UPDATED")));
  expect("deletions are audited", count("MAINTENANCE_WINDOW_DELETED") === 2);
  expect("audits name the creator", audits.every((x) => x.userId === owner.id));
  const edit = audits.find((x) => x.action === "MAINTENANCE_WINDOW_UPDATED" && x.targetId === W3.id)!;
  const text = auditDetail(edit);
  expect("the edit reads as a sentence with what changed", text.includes("W3 renamed") && text.includes("changed: name, suppressAlerts"), text);
  expect("no window change was audited to team B", (await prisma.auditLog.count({ where: { teamId: teamB.id, targetType: "maintenance_window" } })) === 0);

  // Cleanup
  await prisma.team.deleteMany({ where: { id: { in: [teamA.id, teamB.id] } } });
  await prisma.user.deleteMany({ where: { id: { in: [owner.id, operator.id, ownerB.id] } } });
  rmSync(releasesDir, { recursive: true, force: true });

  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await prisma.$disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  rmSync(releasesDir, { recursive: true, force: true });
  process.exit(1);
});
