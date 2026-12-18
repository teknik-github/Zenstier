/**
 * What a device can make the worker store, and about whom.
 *
 *  - Live output chunks are bounded per command: past the budget one SYSTEM
 *    marker is stored and the rest dropped; a redelivered chunk is not
 *    counted twice; the marker's seq is refused from an agent.
 *  - A device cannot report on another device's command, nor close another
 *    device's terminal session with a pty- result.
 *
 * Calls the worker's handlers directly against the database (no broker, no
 * worker process). Publishes go to Redis: point REDIS_URL at a spare DB.
 */
import "dotenv/config";
import { randomUUID } from "node:crypto";
import { prisma } from "../src/server/infrastructure/db/prisma";
import { hashPassword } from "../src/server/modules/auth/password";
import { createTeam } from "../src/server/modules/teams/team.service";
import { handleResult } from "../src/server/worker/handlers";
import { OUTPUT_CHUNK_LIMITS, OUTPUT_TRUNCATED_SEQ } from "../src/lib/output-budget";
import { PROTOCOL_VERSION } from "../src/lib/protocol";
import { TERMINAL_ID_PREFIX } from "../src/server/modules/terminal/terminal.service";

let passed = 0;
let failed = 0;
function expect(name: string, condition: boolean, detail = "") {
  if (condition) {
    passed++;
    console.log(`  ✓ ${name}`);
  } else {
    failed++;
    console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

const msg = (o: Record<string, unknown>) => Buffer.from(JSON.stringify({ v: PROTOCOL_VERSION, ...o }));

async function main() {
  const suffix = Date.now();
  const user = await prisma.user.create({
    data: { email: `wi-${suffix}@test.local`, name: "WI", passwordHash: await hashPassword("not-a-real-password") },
  });
  const team = await createTeam(user.id, `Worker Input ${suffix}`);
  const mkDevice = (tag: string) =>
    prisma.device.create({
      data: { userId: user.id, teamId: team.id, deviceId: `wi-${tag}-${suffix}`, name: tag, status: "ONLINE" },
    });
  const a = await mkDevice("a");
  const b = await mkDevice("b");
  const mkCommand = (deviceId: string) =>
    prisma.command.create({
      data: { userId: user.id, teamId: team.id, deviceId, command: "yes", status: "RUNNING", correlationId: randomUUID() },
    });

  try {
    console.log("\nLive output budget");
    {
      const cmd = await mkCommand(a.id);
      const chunk = "x".repeat(32 * 1024);
      const fits = Math.floor(OUTPUT_CHUNK_LIMITS.bytes / chunk.length);
      for (let seq = 0; seq < fits + 20; seq++) {
        await handleResult(a.deviceId, msg({ id: cmd.id, device_id: a.deviceId, kind: "chunk", seq, stream: "stdout", data: chunk }));
      }
      const rows = await prisma.commandOutput.findMany({ where: { commandId: cmd.id }, select: { seq: true, stream: true, chunk: true } });
      const stored = rows.filter((r) => r.seq !== OUTPUT_TRUNCATED_SEQ);
      const marker = rows.filter((r) => r.seq === OUTPUT_TRUNCATED_SEQ);
      const bytes = stored.reduce((n, r) => n + Buffer.byteLength(r.chunk), 0);
      expect(`chunks stop at the byte budget (${stored.length} stored, ${bytes} bytes)`, stored.length === fits && bytes <= OUTPUT_CHUNK_LIMITS.bytes);
      expect("one SYSTEM truncation marker", marker.length === 1 && marker[0]!.stream === "SYSTEM" && /truncated/.test(marker[0]!.chunk));

      const cmd2 = await mkCommand(a.id);
      for (let i = 0; i < 5; i++) {
        await handleResult(a.deviceId, msg({ id: cmd2.id, device_id: a.deviceId, kind: "chunk", seq: 1, stream: "stdout", data: chunk }));
      }
      for (let seq = 2; seq < fits + 1; seq++) {
        await handleResult(a.deviceId, msg({ id: cmd2.id, device_id: a.deviceId, kind: "chunk", seq, stream: "stdout", data: chunk }));
      }
      const rows2 = await prisma.commandOutput.count({ where: { commandId: cmd2.id, seq: { not: OUTPUT_TRUNCATED_SEQ } } });
      expect(`redelivered chunks are not counted twice (${rows2} stored of ${fits})`, rows2 === fits);

      const cmd3 = await mkCommand(a.id);
      await handleResult(a.deviceId, msg({ id: cmd3.id, device_id: a.deviceId, kind: "chunk", seq: OUTPUT_TRUNCATED_SEQ, stream: "stdout", data: "forged marker" }));
      expect("an agent cannot write the marker's seq", (await prisma.commandOutput.count({ where: { commandId: cmd3.id } })) === 0);
    }

    console.log("\nAnswers about another device");
    {
      const cmd = await mkCommand(a.id);
      await handleResult(b.deviceId, msg({ id: cmd.id, device_id: b.deviceId, kind: "chunk", seq: 0, stream: "stdout", data: "spoof" }));
      await handleResult(b.deviceId, msg({ id: cmd.id, device_id: b.deviceId, kind: "result", status: "completed", exit_code: 0, stdout: "spoof" }));
      const row = await prisma.command.findUniqueOrThrow({ where: { id: cmd.id } });
      expect("another device's chunk and result are ignored", row.status === "RUNNING" && (await prisma.commandOutput.count({ where: { commandId: cmd.id } })) === 0);

      const sessionId = randomUUID();
      await prisma.terminalSession.create({ data: { id: sessionId, teamId: team.id, userId: user.id, deviceId: a.id, cols: 80, rows: 24 } });
      await handleResult(b.deviceId, msg({ id: `${TERMINAL_ID_PREFIX}${sessionId}`, device_id: b.deviceId, kind: "result", status: "failed", error: "nope" }));
      let s = await prisma.terminalSession.findUniqueOrThrow({ where: { id: sessionId } });
      expect("another device cannot close a terminal session", s.closedAt === null);
      await handleResult(a.deviceId, msg({ id: `${TERMINAL_ID_PREFIX}${sessionId}`, device_id: a.deviceId, kind: "result", status: "failed", error: "no pty" }));
      s = await prisma.terminalSession.findUniqueOrThrow({ where: { id: sessionId } });
      expect("its own device's refusal closes it", s.closedAt !== null && s.closeReason === "no pty");
    }
  } finally {
    await prisma.team.delete({ where: { id: team.id } }).catch(() => undefined);
    await prisma.user.delete({ where: { id: user.id } }).catch(() => undefined);
  }

  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  await prisma.$disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
