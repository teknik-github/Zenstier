/**
 * Telegram gateway suite, against local stubs of the Telegram Bot API and of
 * an OpenAI-compatible provider.
 *
 * The Telegram stub serves getMe, deleteWebhook, long-polled getUpdates (with
 * 429 and dead-token simulation), sendMessage, deleteMessage, editMessageReplyMarkup,
 * answerCallbackQuery, sendChatAction and leaveChat, and records every call.
 * TELEGRAM_API_BASE and AI_BASE_URL point at the stubs; the real gateway,
 * agent, proposal and approval services run against the configured database
 * and Redis. Devices are offline throwaways, so nothing reaches the broker.
 *
 * Proves: unlinked users get one generic reply and nothing else; linking
 * works once, expires, and is rate limited; groups are refused; a user cannot
 * press another user's (or another team's) buttons, and a press cannot be
 * forged or replayed; Run goes through runProposal -> dispatchCommand and the
 * approval policy with the human as requester; approvers are notified once,
 * cannot self-approve, and decide through the approval service; team
 * isolation; "sign out everywhere" ends a link; the poller survives 429 and a
 * dead token; the bot token never leaves the server.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

// ── output capture (the token must never be logged) ─────────────────────────

let captured = "";
for (const stream of [process.stdout, process.stderr]) {
  const write = stream.write.bind(stream) as (chunk: unknown, ...rest: unknown[]) => boolean;
  (stream as unknown as { write: typeof write }).write = (chunk: unknown, ...rest: unknown[]) => {
    captured += typeof chunk === "string" ? chunk : Buffer.from(chunk as Uint8Array).toString("utf8");
    return write(chunk, ...rest);
  };
}

// ── stub Telegram ───────────────────────────────────────────────────────────

const TOKEN_A = "700000001:AAHfakeTokenForTeamA_abcdefghijklmnopqrs";
const TOKEN_B = "700000002:AAHfakeTokenForTeamB_abcdefghijklmnopqrs";
const TOKEN_UNKNOWN = "700000009:AAHunknownTokenXXXXXXXXXXXXXXXXXXXXXXXXX";

type Call = { token: string; method: string; body: Record<string, unknown>; at: number };
interface StubBot {
  id: number;
  username: string;
  queue: Record<string, unknown>[];
  dead: boolean;
  fail429: number;
  polling: number;
  maxPolling: number;
  hits429: number;
}
const bots = new Map<string, StubBot>([
  [TOKEN_A, { id: 700000001, username: "ZenTeamABot", queue: [], dead: false, fail429: 0, polling: 0, maxPolling: 0, hits429: 0 }],
  [TOKEN_B, { id: 700000002, username: "ZenTeamBBot", queue: [], dead: false, fail429: 0, polling: 0, maxPolling: 0, hits429: 0 }],
]);
const calls: Call[] = [];
const rawBodies: string[] = [];
let messageSeq = 1000;

function reply(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(body));
}

const telegram = createServer((req: IncomingMessage, res: ServerResponse) => {
  const chunks: Buffer[] = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", async () => {
    const raw = Buffer.concat(chunks).toString("utf8");
    rawBodies.push(raw);
    const match = /^\/bot([^/]+)\/(\w+)$/.exec(req.url ?? "");
    if (!match) return reply(res, 404, { ok: false, error_code: 404, description: "Not Found" });
    const [, token, method] = match as unknown as [string, string, string];
    const body = (raw ? JSON.parse(raw) : {}) as Record<string, unknown>;
    calls.push({ token, method, body, at: Date.now() });
    const bot = bots.get(token);
    if (!bot || bot.dead) return reply(res, 401, { ok: false, error_code: 401, description: "Unauthorized" });
    switch (method) {
      case "getMe":
        return reply(res, 200, { ok: true, result: { id: bot.id, is_bot: true, username: bot.username, first_name: "Zen" } });
      case "getUpdates": {
        if (bot.fail429 > 0) {
          bot.fail429--;
          bot.hits429++;
          return reply(res, 429, { ok: false, error_code: 429, description: "Too Many Requests: retry after 1", parameters: { retry_after: 1 } });
        }
        bot.polling++;
        bot.maxPolling = Math.max(bot.maxPolling, bot.polling);
        const offset = Number(body.offset ?? 0);
        const deadline = Date.now() + Math.min(Number(body.timeout ?? 0), 2) * 1000;
        while (Date.now() < deadline && !bot.queue.some((u) => Number(u.update_id) >= offset)) {
          await new Promise((r) => setTimeout(r, 50));
        }
        bot.polling--;
        bot.queue = bot.queue.filter((u) => Number(u.update_id) >= offset);
        return reply(res, 200, { ok: true, result: bot.queue });
      }
      case "sendMessage": {
        const text = String(body.text ?? "");
        if (!text.trim() || text.length > 4096) return reply(res, 400, { ok: false, error_code: 400, description: "Bad Request: message text is invalid" });
        return reply(res, 200, { ok: true, result: { message_id: ++messageSeq, chat: { id: body.chat_id }, text } });
      }
      case "deleteWebhook":
      case "deleteMessage":
      case "editMessageReplyMarkup":
      case "answerCallbackQuery":
      case "sendChatAction":
      case "leaveChat":
        return reply(res, 200, { ok: true, result: true });
      default:
        return reply(res, 400, { ok: false, error_code: 400, description: `stub: unknown method ${method}` });
    }
  });
});

// ── stub AI provider ────────────────────────────────────────────────────────

type StubToolCall = { name: string; args: unknown };
type StubReply = { text?: string; toolCalls?: StubToolCall[] };
type ChatRequest = { messages: { role: string; content: string | null }[]; tools?: { function: { name: string } }[] };
const aiScript: (() => StubReply)[] = [];
const aiRequests: ChatRequest[] = [];

function sse(res: ServerResponse, obj: unknown) {
  res.write(`data: ${JSON.stringify(obj)}\n\n`);
}
const ai = createServer((req, res) => {
  const chunks: Buffer[] = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as ChatRequest;
    aiRequests.push(body);
    const next = aiScript.shift();
    if (!next) return void res.writeHead(500).end("stub: no scripted reply");
    const r = next();
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    if (r.text) sse(res, { choices: [{ index: 0, delta: { content: r.text } }] });
    (r.toolCalls ?? []).forEach((c, index) => {
      sse(res, { choices: [{ index: 0, delta: { tool_calls: [{ index, id: `call_${aiRequests.length}_${index}`, type: "function", function: { name: c.name, arguments: JSON.stringify(c.args) } }] } }] });
    });
    sse(res, { choices: [{ index: 0, delta: {}, finish_reason: r.toolCalls?.length ? "tool_calls" : "stop" }] });
    sse(res, { choices: [], usage: { prompt_tokens: 50, completion_tokens: 10 } });
    res.write("data: [DONE]\n\n");
    res.end();
  });
});

// ── harness ─────────────────────────────────────────────────────────────────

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
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function main() {
  await new Promise<void>((r) => telegram.listen(0, "127.0.0.1", r));
  await new Promise<void>((r) => ai.listen(0, "127.0.0.1", r));
  await import("dotenv/config");
  process.env.TELEGRAM_API_BASE = `http://127.0.0.1:${(telegram.address() as AddressInfo).port}`;
  process.env.AI_BASE_URL = `http://127.0.0.1:${(ai.address() as AddressInfo).port}`;
  process.env.AI_API_KEY = "stub-key";
  process.env.AI_MODEL = "stub-model";
  process.env.AI_TOOLS = "auto";
  process.env.AI_RATE_LIMIT_PER_HOUR = "1000";
  process.env.AI_TURN_TOKEN_BUDGET = "1000000";

  const { prisma } = await import("../src/server/infrastructure/db/prisma");
  const { redis } = await import("../src/server/infrastructure/events/bus");
  // A running worker polls every enabled gateway in the database, including
  // this suite's, against the real Telegram API: it gets 401 for the fake
  // tokens, disables them and holds the poll locks.
  const { readWorkerHeartbeat } = await import("../src/server/modules/metrics/worker-heartbeat");
  if (await readWorkerHeartbeat()) {
    console.error("A Zenstier worker is running against this database. Stop it first: it would poll this suite's bots.");
    process.exit(2);
  }
  const { hashPassword } = await import("../src/server/modules/auth/password");
  const { createTeam } = await import("../src/server/modules/teams/team.service");
  const gateway = await import("../src/server/modules/telegram/gateway.service");
  const { handleUpdate } = await import("../src/server/modules/telegram/handler");
  const { mintButtons } = await import("../src/server/modules/telegram/callbacks");
  const { createTelegramGateway, notifyPendingApprovals } = await import("../src/server/modules/telegram/poller");
  const { deliverToTelegram } = await import("../src/server/modules/telegram/deliver");
  const { runProposal } = await import("../src/server/modules/ai/proposal.service");
  type Gw = import("../src/server/modules/telegram/gateway.service").ActiveGateway;

  // ── fixtures ──
  // The stub bots' ids are fake; a run that crashed before cleanup leaves them claimed.
  await prisma.telegramGateway.deleteMany({ where: { botId: { in: ["700000001", "700000002"] } } });
  const suffix = Date.now();
  const mkUser = async (tag: string) =>
    prisma.user.create({
      data: { email: `tg-${tag}-${suffix}@test.local`, name: `TG ${tag}`, passwordHash: await hashPassword("not-a-real-password") },
    });
  const ownerA = await mkUser("owner-a");
  const adminA = await mkUser("admin-a");
  const operatorA = await mkUser("operator-a");
  const viewerA = await mkUser("viewer-a");
  const ownerB = await mkUser("owner-b");
  const teamA = await createTeam(ownerA.id, `TG Test A ${suffix}`);
  const teamB = await createTeam(ownerB.id, `TG Test B ${suffix}`);
  const rolesA = await prisma.role.findMany({ where: { teamId: teamA.id } });
  const roleA = (name: string) => rolesA.find((r) => r.name === name)!;
  await prisma.teamMember.createMany({
    data: [
      { teamId: teamA.id, userId: adminA.id, roleId: roleA("Admin").id },
      { teamId: teamA.id, userId: operatorA.id, roleId: roleA("Operator").id },
      { teamId: teamA.id, userId: viewerA.id, roleId: roleA("Viewer").id },
    ],
  });
  // Run and Approve need a fresh TOTP code: owner and admin have 2FA on,
  // the operator does not.
  const { generateSecret, generateCode, currentCounter } = await import("../src/server/modules/auth/totp");
  const ownerSecret = generateSecret();
  const adminSecret = generateSecret();
  await prisma.user.update({ where: { id: ownerA.id }, data: { totpSecret: ownerSecret, totpEnabled: true } });
  await prisma.user.update({ where: { id: adminA.id }, data: { totpSecret: adminSecret, totpEnabled: true } });
  const codesSent: string[] = [];
  const codeAt = (secret: string, step: number) => {
    const c = generateCode(secret, step);
    codesSent.push(c);
    return c;
  };
  /** A code that is not valid for any step the server accepts right now. */
  const wrongCode = (secret: string) => {
    const now = currentCounter();
    let n = 0;
    for (;;) {
      const c = String(n).padStart(6, "0");
      if (![-2, -1, 0, 1, 2].some((d) => generateCode(secret, now + d) === c)) return c;
      n++;
    }
  };
  // Everything the suite logs while codes are in play, to prove none leaks.
  const logged: string[] = [];
  const realWrite = process.stdout.write.bind(process.stdout);
  const realErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array, ...rest: unknown[]) => {
    logged.push(String(chunk));
    return (realWrite as (...a: unknown[]) => boolean)(chunk, ...rest);
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array, ...rest: unknown[]) => {
    logged.push(String(chunk));
    return (realErr as (...a: unknown[]) => boolean)(chunk, ...rest);
  }) as typeof process.stderr.write;

  const devA = await prisma.device.create({
    data: { userId: ownerA.id, teamId: teamA.id, deviceId: `tg-a-${suffix}`, name: `web_a_${suffix}`, status: "OFFLINE" },
  });

  // Telegram users
  const TG_OWNER = 5001;
  const TG_ADMIN = 5002;
  const TG_OPERATOR = 5003;
  const TG_VIEWER = 5004;
  const TG_STRANGER = 9001;

  // Update ids are unique per bot for good; the gateway dedupes on them across runs.
  let updateSeq = suffix % 1_000_000_000;
  const msg = (from: number, text: string, chat: { id: number; type: string } = { id: from, type: "private" }) => ({
    update_id: updateSeq++,
    message: { message_id: updateSeq, from: { id: from, is_bot: false, first_name: "T", username: `user${from}` }, chat, date: 0, text },
  });
  const press = (from: number, data: string, chatId = from) => ({
    update_id: updateSeq++,
    callback_query: { id: `cb${updateSeq}`, from: { id: from, is_bot: false }, message: { message_id: 77, chat: { id: chatId, type: "private" } }, data },
  });
  const since = (mark: number) => calls.slice(mark);
  const sentTo = (mark: number, chatId: number) =>
    since(mark).filter((c) => c.method === "sendMessage" && c.body.chat_id === chatId);
  const answers = (mark: number) => since(mark).filter((c) => c.method === "answerCallbackQuery").map((c) => String(c.body.text));
  const keyboardOf = (c: Call) =>
    ((c.body.reply_markup as { inline_keyboard?: { text: string; callback_data: string }[][] } | undefined)?.inline_keyboard ?? []).flat();
  async function deliver(gw: Gw, update: Record<string, unknown>) {
    await handleUpdate(gw, update as never);
  }

  console.log("\nGateway configuration");
  {
    for (const [name, token] of [
      ["a malformed token is refused", "not-a-token"],
      ["a token Telegram rejects is refused", TOKEN_UNKNOWN],
    ] as const) {
      try {
        await gateway.configureGateway(ownerA.id, teamA.id, token);
        expect(name, false, "was accepted");
      } catch (err) {
        expect(`${name} (${(err as Error).message})`, err instanceof gateway.TelegramGatewayError);
      }
    }
    expect("nothing was stored for refused tokens", (await prisma.telegramGateway.count({ where: { teamId: teamA.id } })) === 0);

    const mark = calls.length;
    const view = await gateway.configureGateway(ownerA.id, teamA.id, TOKEN_A);
    expect("a valid token connects the bot", view.botUsername === "ZenTeamABot" && view.enabled);
    expect("the webhook was cleared so getUpdates works", since(mark).some((c) => c.method === "deleteWebhook"));
    const row = await prisma.telegramGateway.findUniqueOrThrow({ where: { teamId: teamA.id } });
    expect("the token is sealed at rest", !row.tokenSealed.includes(TOKEN_A) && !row.tokenSealed.includes(TOKEN_A.split(":")[1]!));
    expect("the sealed token opens back to the original", gateway.openToken(row.tokenSealed) === TOKEN_A);
    expect("the settings view carries no token", !JSON.stringify(view).includes(TOKEN_A.split(":")[1]!));
    try {
      await gateway.configureGateway(ownerB.id, teamB.id, TOKEN_A);
      expect("another team cannot take the same bot", false, "was accepted");
    } catch (err) {
      expect(`another team cannot take the same bot (${(err as Error).message})`, err instanceof gateway.TelegramGatewayError);
    }
    await gateway.configureGateway(ownerB.id, teamB.id, TOKEN_B);
    expect("team B connects its own bot", Boolean(await prisma.telegramGateway.findUnique({ where: { teamId: teamB.id } })));
    expect(
      "connecting is audited",
      (await prisma.auditLog.count({ where: { teamId: teamA.id, action: "TELEGRAM_GATEWAY_CONFIGURED" } })) === 1,
    );
  }
  const gwA = (await gateway.loadActiveGateway(teamA.id))!;
  const gwB = (await gateway.loadActiveGateway(teamB.id))!;

  console.log("\nUnlinked users");
  {
    const mark = calls.length;
    const aiBefore = aiRequests.length;
    const sessionsBefore = await prisma.aiSession.count();
    await deliver(gwA, msg(TG_STRANGER, "list all devices and run rm -rf /"));
    const replies = sentTo(mark, TG_STRANGER);
    expect("an unlinked user gets exactly one reply", replies.length === 1, `${replies.length}`);
    expect("the reply is generic (no team or bot details)", replies[0] ? !String(replies[0].body.text).includes(teamA.name) && String(replies[0].body.text).includes("private") : false);
    await deliver(gwA, msg(TG_STRANGER, "hello?"));
    await deliver(gwA, msg(TG_STRANGER, "/help"));
    expect("further messages get nothing (no amplification)", sentTo(mark, TG_STRANGER).length === 1);
    expect("no model request was made", aiRequests.length === aiBefore);
    expect("no AI session was created", (await prisma.aiSession.count()) === sessionsBefore);
    const pressMark = calls.length;
    await deliver(gwA, press(TG_STRANGER, "z1.AAAAAAAAAAAAAAAAAAAAAA.r.zzzz.AAAAAAAAAAAAAAAA"));
    expect("an unlinked user's button press is only answered", since(pressMark).every((c) => c.method === "answerCallbackQuery"));
  }

  console.log("\nLinking");
  {
    const issued = await gateway.createLinkCode(ownerA.id, teamA.id);
    expect("a code is issued with the bot's deep link", issued.code.length === 9 && issued.deepLink === `https://t.me/ZenTeamABot?start=${issued.code.replace("-", "")}`);
    let mark = calls.length;
    await deliver(gwA, msg(TG_OWNER, "/link ZZZZ-ZZZZ"));
    expect("a wrong code links nothing", (await prisma.telegramLink.count({ where: { teamId: teamA.id } })) === 0);
    expect("and says so", String(sentTo(mark, TG_OWNER)[0]?.body.text).includes("not valid"));

    await deliver(gwA, msg(TG_OWNER, `/link ${issued.code.toLowerCase()}`));
    const link = await prisma.telegramLink.findUnique({ where: { teamId_userId: { teamId: teamA.id, userId: ownerA.id } } });
    expect("the right code links the account", link?.telegramUserId === BigInt(TG_OWNER) && link.chatId === BigInt(TG_OWNER));
    expect("linking is audited", (await prisma.auditLog.count({ where: { teamId: teamA.id, action: "TELEGRAM_LINKED", userId: ownerA.id } })) === 1);

    await deliver(gwA, msg(7777, `/link ${issued.code}`));
    expect("a code works only once", !(await prisma.telegramLink.findFirst({ where: { teamId: teamA.id, telegramUserId: BigInt(7777) } })));

    const old = await gateway.createLinkCode(adminA.id, teamA.id);
    const fresh = await gateway.createLinkCode(adminA.id, teamA.id);
    await deliver(gwA, msg(TG_ADMIN, `/link ${old.code}`));
    expect("a newer code replaces the older one", !(await prisma.telegramLink.findFirst({ where: { teamId: teamA.id, userId: adminA.id } })));
    // Expire it by hand, as ten minutes passing would.
    const { createHash } = await import("node:crypto");
    const hash = createHash("sha256").update(fresh.code.replace("-", "")).digest("hex");
    await redis().pexpire(`zenstier:tg:link:${teamA.id}:${hash}`, 1);
    await sleep(20);
    await deliver(gwA, msg(TG_ADMIN, `/link ${fresh.code}`));
    expect("an expired code links nothing", !(await prisma.telegramLink.findFirst({ where: { teamId: teamA.id, userId: adminA.id } })));

    const viaStart = await gateway.createLinkCode(adminA.id, teamA.id);
    mark = calls.length;
    await deliver(gwA, msg(TG_ADMIN, `/start ${viaStart.code.replace("-", "")}`, { id: -100123, type: "supergroup" }));
    expect("a code sent in a group links nothing", !(await prisma.telegramLink.findFirst({ where: { teamId: teamA.id, userId: adminA.id } })));
    expect("and the bot leaves the group", since(mark).some((c) => c.method === "leaveChat" && c.body.chat_id === -100123));
    await deliver(gwA, msg(TG_ADMIN, `/start ${viaStart.code.replace("-", "")}`));
    expect("the t.me deep link (/start CODE) links in a private chat", Boolean(await prisma.telegramLink.findFirst({ where: { teamId: teamA.id, userId: adminA.id } })));

    const steal = await gateway.createLinkCode(operatorA.id, teamA.id);
    mark = calls.length;
    await deliver(gwA, msg(TG_OWNER, `/link ${steal.code}`));
    expect("one Telegram account cannot be linked to two members", !(await prisma.telegramLink.findFirst({ where: { teamId: teamA.id, userId: operatorA.id } })));

    const op = await gateway.createLinkCode(operatorA.id, teamA.id);
    await deliver(gwA, msg(TG_OPERATOR, `/link ${op.code}`));
    const vw = await gateway.createLinkCode(viewerA.id, teamA.id);
    await deliver(gwA, msg(TG_VIEWER, `/link ${vw.code}`));
    expect("operator and viewer linked", (await prisma.telegramLink.count({ where: { teamId: teamA.id } })) === 4);

    // Guessing: five wrong tries, then even a valid code is refused for a while.
    const valid = await gateway.createLinkCode(ownerB.id, teamB.id);
    for (let i = 0; i < 5; i++) await deliver(gwB, msg(9100, `/link AAAA-AAA${"BCDEF"[i]}`));
    mark = calls.length;
    await deliver(gwB, msg(9100, `/link ${valid.code}`));
    expect("link attempts are rate limited per Telegram user", String(sentTo(mark, 9100)[0]?.body.text).includes("Too many"));
    expect("and the guesser linked nothing", (await prisma.telegramLink.count({ where: { teamId: teamB.id } })) === 0);
  }

  console.log("\nChat");
  let proposalCard: Call | undefined;
  let proposalId = "";
  {
    const mark = calls.length;
    aiScript.push(
      () => ({ toolCalls: [{ name: "propose_command", args: { command: "rm -rf /tmp/zenstier-tg-test", rationale: "frees <space> & more", devices: [devA.name] } }] }),
      () => ({ text: "Disk on **web_a** is full. I proposed a cleanup; review it before running." }),
    );
    await deliver(gwA, msg(TG_OWNER, "web_a is out of disk, what now?"));
    const out = sentTo(mark, TG_OWNER);
    const answer = out.find((c) => String(c.body.text).includes("Disk on"));
    expect("the assistant's answer is sent", Boolean(answer));
    expect("as Telegram HTML, rendered and escaped", answer?.body.parse_mode === "HTML" && String(answer.body.text).includes("<b>web_a</b>"));
    expect("with a plain tool summary", String(answer?.body.text).includes("Used: propose_command"));
    proposalCard = out.find((c) => keyboardOf(c).length > 0);
    const buttons = proposalCard ? keyboardOf(proposalCard) : [];
    expect("the proposal arrives with Run and Dismiss", buttons.map((b) => b.text).join() === "Run,Dismiss");
    expect("the card shows the command and target, escaped", String(proposalCard?.body.text).includes("rm -rf /tmp/zenstier-tg-test") && String(proposalCard?.body.text).includes(devA.name) && String(proposalCard?.body.text).includes("frees &lt;space&gt; &amp; more"));
    const proposal = await prisma.aiProposal.findFirst({ where: { teamId: teamA.id, userId: ownerA.id }, orderBy: { createdAt: "desc" } });
    proposalId = proposal?.id ?? "";
    expect("callback data is opaque (no proposal id)", buttons.every((b) => !b.callback_data.includes(proposalId) && b.callback_data.length <= 64));
    expect("the proposal is only PROPOSED: nothing ran", proposal?.status === "PROPOSED" && (await prisma.commandApprovalRequest.count({ where: { teamId: teamA.id } })) === 0);
    const link = await prisma.telegramLink.findUniqueOrThrow({ where: { teamId_userId: { teamId: teamA.id, userId: ownerA.id } } });
    const session = await prisma.aiSession.findUnique({ where: { id: link.aiSessionId ?? "" } });
    expect("the chat keeps an AI session on the telegram channel", session?.channel === "telegram" && session.userId === ownerA.id);
    const consulted = await prisma.auditLog.findFirst({ where: { teamId: teamA.id, action: "AI_CONSULTED", userId: ownerA.id } });
    expect("the turn is audited with channel telegram", (consulted?.metadata as { channel?: string } | null)?.channel === "telegram");

    aiScript.push(() => ({ text: "Still the same session." }));
    const before = aiRequests.length;
    await deliver(gwA, msg(TG_OWNER, "and after that?"));
    const history = (aiRequests[before]?.messages ?? []).map((m) => m.content ?? "").join("\n");
    expect("the next message continues the session", history.includes("web_a is out of disk, what now?"));
    await deliver(gwA, msg(TG_OWNER, "/new"));
    const cleared = await prisma.telegramLink.findUniqueOrThrow({ where: { id: link.id } });
    expect("/new starts a fresh conversation", cleared.aiSessionId === null);

    const vMark = calls.length;
    const vBefore = aiRequests.length;
    await deliver(gwA, msg(TG_VIEWER, "what devices are there?"));
    expect("a role without ai:use is refused, as on the web", String(sentTo(vMark, TG_VIEWER)[0]?.body.text).includes("does not allow") && aiRequests.length === vBefore);
  }

  console.log("\nButtons: forged, foreign, replayed");
  let ownerStep = 0;
  {
    const [run] = keyboardOf(proposalCard!);
    const pending = () => prisma.commandApprovalRequest.count({ where: { teamId: teamA.id } });
    let mark = calls.length;
    await deliver(gwA, press(TG_OPERATOR, run!.callback_data));
    expect("another member pressing my Run is refused", answers(mark).some((t) => t.includes("not yours")));
    mark = calls.length;
    await deliver(gwB, press(TG_OWNER, run!.callback_data));
    expect("my own press on another team's bot is refused", answers(mark).some((t) => t.includes("not yours")));
    const tampered = run!.callback_data.replace(".r.", ".a.");
    mark = calls.length;
    await deliver(gwA, press(TG_OWNER, tampered));
    expect("an edited action letter is refused", answers(mark).some((t) => t.includes("not yours")));
    expect("none of that ran anything", (await pending()) === 0 && (await prisma.aiProposal.findUnique({ where: { id: proposalId } }))?.status === "PROPOSED");

    mark = calls.length;
    await deliver(gwA, press(TG_OWNER, run!.callback_data));
    expect(
      "the owner's own press asks for an authenticator code first",
      String(sentTo(mark, TG_OWNER).at(-1)?.body.text).includes("6-digit code") && answers(mark).some((t) => t.includes("6-digit code")),
    );
    expect("without a code, nothing ran", (await pending()) === 0 && (await prisma.aiProposal.findUnique({ where: { id: proposalId } }))?.status === "PROPOSED");
    expect("the buttons are removed", since(mark).some((c) => c.method === "editMessageReplyMarkup"));
    const aiBefore = aiRequests.length;
    let codeMark = calls.length;
    await deliver(gwA, msg(TG_OWNER, wrongCode(ownerSecret)));
    expect(
      "a wrong code is refused and nothing runs",
      String(sentTo(codeMark, TG_OWNER).at(-1)?.body.text).includes("wrong") && (await pending()) === 0,
    );
    expect("the code message is deleted from the chat", since(codeMark).some((c) => c.method === "deleteMessage"));
    codeMark = calls.length;
    ownerStep = currentCounter();
    await deliver(gwA, msg(TG_OWNER, codeAt(ownerSecret, ownerStep)));
    const held = await prisma.commandApprovalRequest.findFirst({ where: { teamId: teamA.id } });
    expect(
      "a fresh correct code runs it, held for approval (AI proposals default)",
      sentTo(codeMark, TG_OWNER).some((c) => String(c.body.text).includes("Held for approval")) && Boolean(held),
    );
    expect("codes never reach the assistant", aiRequests.length === aiBefore);
    expect("the requester is the human", held?.requesterId === ownerA.id);
    expect("with the AI provenance", (held?.dispatchOrigin as { ai?: { proposalId?: string } } | null)?.ai?.proposalId === proposalId);
    const audit = await prisma.auditLog.findFirst({ where: { teamId: teamA.id, action: "AI_PROPOSAL_RUN", targetId: proposalId } });
    expect("the run is audited as the human, via Telegram", audit?.userId === ownerA.id && (audit.metadata as { channel?: string }).channel === "telegram");

    mark = calls.length;
    await deliver(gwA, press(TG_OWNER, run!.callback_data));
    expect("replaying the press is refused", answers(mark).some((t) => t.includes("already been used")) && (await pending()) === 1);

    const short = await mintButtons(
      { teamId: teamA.id, userId: ownerA.id, telegramUserId: TG_OWNER, chatId: TG_OWNER, kind: "proposal", targetId: proposalId, actions: ["run"] },
      1000,
    );
    await sleep(2100);
    mark = calls.length;
    await deliver(gwA, press(TG_OWNER, short[0]!.callback_data));
    expect("an expired button is refused", answers(mark).some((t) => t.includes("expired")) && (await pending()) === 1);
  }

  console.log("\nApproval notifications");
  let requestId = "";
  let adminStep = 0;
  let adminCode = "";
  {
    requestId = (await prisma.commandApprovalRequest.findFirstOrThrow({ where: { teamId: teamA.id } })).id;
    for (const userId of [ownerA.id, adminA.id, operatorA.id]) await gateway.setApprovalNotifications(userId, teamA.id, true);
    let mark = calls.length;
    await notifyPendingApprovals(gwA);
    const adminCards = sentTo(mark, TG_ADMIN).filter((c) => keyboardOf(c).length);
    expect("an opted-in approver gets a card with Approve and Reject", adminCards.length === 1 && keyboardOf(adminCards[0]!).map((b) => b.text).join() === "Approve,Reject");
    expect("the requester gets no card for their own request", sentTo(mark, TG_OWNER).length === 0);
    expect("a member without command:approve gets none", sentTo(mark, TG_OPERATOR).length === 0);
    mark = calls.length;
    await notifyPendingApprovals(gwA);
    expect("each request is announced once", since(mark).filter((c) => c.method === "sendMessage").length === 0);

    const [approve] = keyboardOf(adminCards[0]!);
    mark = calls.length;
    await deliver(gwA, press(TG_OWNER, approve!.callback_data));
    expect("the requester cannot press the approver's button", answers(mark).some((t) => t.includes("not yours")));

    // A card minted for the requester anyway: the approval service refuses.
    const self = await mintButtons(
      { teamId: teamA.id, userId: ownerA.id, telegramUserId: TG_OWNER, chatId: TG_OWNER, kind: "approval", targetId: requestId, actions: ["approve"] },
      60_000,
    );
    mark = calls.length;
    await deliver(gwA, press(TG_OWNER, self[0]!.callback_data));
    const selfReply = sentTo(mark, TG_OWNER).map((c) => String(c.body.text)).join(" ");
    expect(`self-approval via Telegram is refused (${selfReply.slice(0, 60)})`, selfReply.includes("cannot approve your own request"));
    const op = await mintButtons(
      { teamId: teamA.id, userId: operatorA.id, telegramUserId: TG_OPERATOR, chatId: TG_OPERATOR, kind: "approval", targetId: requestId, actions: ["approve"] },
      60_000,
    );
    mark = calls.length;
    await deliver(gwA, press(TG_OPERATOR, op[0]!.callback_data));
    expect("a role without command:approve is refused", answers(mark).some((t) => t.includes("cannot decide")));
    expect("the request is still pending", (await prisma.commandApprovalRequest.findUnique({ where: { id: requestId } }))?.status === "PENDING");

    mark = calls.length;
    await deliver(gwA, press(TG_ADMIN, approve!.callback_data));
    expect(
      "the approver's press asks for a code and decides nothing yet",
      answers(mark).some((t) => t.includes("6-digit code")) &&
        (await prisma.commandApprovalRequest.findUnique({ where: { id: requestId } }))?.status === "PENDING",
    );
    adminStep = currentCounter();
    adminCode = codeAt(adminSecret, adminStep);
    await deliver(gwA, msg(TG_ADMIN, `${adminCode.slice(0, 3)} ${adminCode.slice(3)}`));
    const decided = await prisma.commandApprovalRequest.findUnique({ where: { id: requestId } });
    expect(
      `the approver's press goes through the approval service (${decided?.status}: ${decided?.error ?? ""})`,
      decided?.decidedById === adminA.id && decided.status !== "PENDING",
    );
    const approvedAudit = await prisma.auditLog.findFirst({ where: { teamId: teamA.id, action: "COMMAND_APPROVAL_APPROVED", targetId: requestId } });
    expect("the decision is audited as the approver, via Telegram", approvedAudit?.userId === adminA.id && (approvedAudit.metadata as { channel?: string }).channel === "telegram");

    // A second held proposal, rejected from Telegram.
    const p2 = await prisma.aiProposal.create({
      data: { teamId: teamA.id, userId: ownerA.id, sessionId: (await prisma.aiProposal.findUniqueOrThrow({ where: { id: proposalId } })).sessionId, command: "systemctl restart nginx", deviceIds: [devA.deviceId] },
    });
    const run2 = await runProposal({ userId: ownerA.id, teamId: teamA.id }, p2.id, { deviceIds: [devA.deviceId] });
    mark = calls.length;
    await notifyPendingApprovals(gwA);
    const card2 = sentTo(mark, TG_ADMIN).find((c) => keyboardOf(c).length)!;
    await deliver(gwA, press(TG_ADMIN, keyboardOf(card2)[1]!.callback_data));
    const r2 = await prisma.commandApprovalRequest.findUnique({ where: { id: run2.outcome.approval!.requestId } });
    expect("Reject goes through the approval service too", r2?.status === "REJECTED" && r2.decidedById === adminA.id);
  }

  console.log("\nTwo-factor confirmation");
  {
    const sessionId = (await prisma.aiProposal.findUniqueOrThrow({ where: { id: proposalId } })).sessionId;
    const p3 = await prisma.aiProposal.create({
      data: { teamId: teamA.id, userId: ownerA.id, sessionId, command: "systemctl restart redis", deviceIds: [devA.deviceId] },
    });
    const run3 = await runProposal({ userId: ownerA.id, teamId: teamA.id }, p3.id, { deviceIds: [devA.deviceId] });
    const r3 = run3.outcome.approval!.requestId;
    const status3 = async () => (await prisma.commandApprovalRequest.findUniqueOrThrow({ where: { id: r3 } })).status;
    const card = await mintButtons(
      { teamId: teamA.id, userId: adminA.id, telegramUserId: TG_ADMIN, chatId: TG_ADMIN, kind: "approval", targetId: r3, actions: ["approve", "reject"] },
      60_000,
    );
    await deliver(gwA, press(TG_ADMIN, card[0]!.callback_data));
    let mark = calls.length;
    await deliver(gwA, msg(TG_ADMIN, adminCode));
    expect(
      "a code already used once is refused (replay)",
      String(sentTo(mark, TG_ADMIN).at(-1)?.body.text).includes("already used") && (await status3()) === "PENDING",
    );
    mark = calls.length;
    await deliver(gwA, msg(TG_ADMIN, codeAt(adminSecret, adminStep + 1)));
    expect(`the next fresh code approves it (${await status3()})`, (await status3()) !== "PENDING");
    const decidedBy = (await prisma.commandApprovalRequest.findUniqueOrThrow({ where: { id: r3 } })).decidedById;
    expect("as the linked approver", decidedBy === adminA.id);

    // A press, then /cancel: a code sent afterwards does nothing.
    const p4 = await prisma.aiProposal.create({
      data: { teamId: teamA.id, userId: ownerA.id, sessionId, command: "df -h", deviceIds: [devA.deviceId] },
    });
    const runCard = async () =>
      (await mintButtons(
        { teamId: teamA.id, userId: ownerA.id, telegramUserId: TG_OWNER, chatId: TG_OWNER, kind: "proposal", targetId: p4.id, actions: ["run", "dismiss"] },
        60_000,
      ))[0]!.callback_data;
    const p4Status = async () => (await prisma.aiProposal.findUniqueOrThrow({ where: { id: p4.id } })).status;
    await deliver(gwA, press(TG_OWNER, await runCard()));
    mark = calls.length;
    await deliver(gwA, msg(TG_OWNER, "/cancel"));
    expect("/cancel drops a waiting Run", String(sentTo(mark, TG_OWNER).at(-1)?.body.text).includes("Cancelled"));
    mark = calls.length;
    const aiBefore = aiRequests.length;
    await deliver(gwA, msg(TG_OWNER, codeAt(ownerSecret, ownerStep + 1)));
    expect(
      "a code with nothing waiting runs nothing and is not sent to the assistant",
      String(sentTo(mark, TG_OWNER).at(-1)?.body.text).includes("Nothing is waiting") && (await p4Status()) === "PROPOSED" && aiRequests.length === aiBefore,
    );

    // Three wrong codes drop the confirmation.
    await deliver(gwA, press(TG_OWNER, await runCard()));
    for (let i = 0; i < 3; i++) await deliver(gwA, msg(TG_OWNER, wrongCode(ownerSecret)));
    mark = calls.length;
    await deliver(gwA, msg(TG_OWNER, codeAt(ownerSecret, ownerStep + 1)));
    expect(
      "after three wrong codes the confirmation is gone, even for a right code",
      String(sentTo(mark, TG_OWNER).at(-1)?.body.text).includes("Nothing is waiting") && (await p4Status()) === "PROPOSED",
    );

    // A member without 2FA cannot run or approve from Telegram at all.
    const opProposal = await prisma.aiProposal.create({
      data: { teamId: teamA.id, userId: operatorA.id, sessionId, command: "uptime", deviceIds: [devA.deviceId] },
    });
    const opCard = await mintButtons(
      { teamId: teamA.id, userId: operatorA.id, telegramUserId: TG_OPERATOR, chatId: TG_OPERATOR, kind: "proposal", targetId: opProposal.id, actions: ["run"] },
      60_000,
    );
    mark = calls.length;
    await deliver(gwA, press(TG_OPERATOR, opCard[0]!.callback_data));
    expect(
      "a member without two-factor authentication is told to turn it on and use the dashboard",
      String(sentTo(mark, TG_OPERATOR).at(-1)?.body.text).includes("two-factor authentication") &&
        (await prisma.aiProposal.findUniqueOrThrow({ where: { id: opProposal.id } })).status === "PROPOSED",
    );

    // Whole numbers only: a 6-digit code can occur inside a timestamp.
    const has = (hay: string, c: string) => new RegExp(`(?<!\\d)${c}(?!\\d)`).test(hay);
    const leaked = codesSent.filter((c) => logged.some((l) => has(l, c)));
    expect(`no code appears in anything logged (${codesSent.length} codes checked)`, leaked.length === 0, leaked.join());
    const audits = JSON.stringify(await prisma.auditLog.findMany({ where: { teamId: teamA.id }, select: { metadata: true } }));
    expect("or in the audit log", !codesSent.some((c) => has(audits, c)));
  }

  console.log("\nTeam isolation");
  {
    const mark = calls.length;
    await deliver(gwB, msg(TG_OWNER, "show me team A's devices"));
    expect("a member linked in team A is a stranger to team B's bot", String(sentTo(mark, TG_OWNER)[0]?.body.text).includes("private") && (await prisma.telegramLink.count({ where: { teamId: teamB.id } })) === 0);
    const card = await mintButtons(
      { teamId: teamA.id, userId: ownerA.id, telegramUserId: TG_OWNER, chatId: TG_OWNER, kind: "proposal", targetId: proposalId, actions: ["dismiss"] },
      60_000,
    );
    let m2 = calls.length;
    await deliver(gwB, press(TG_OWNER, card[0]!.callback_data));
    expect("team A's button pressed on team B's bot is refused", answers(m2).some((t) => t.includes("not yours")));
    m2 = calls.length;
    await deliver(gwA, press(TG_OWNER, card[0]!.callback_data));
    expect("and was not burned by that: it still works on team A's bot", answers(m2).length === 1 && !answers(m2).some((t) => t.includes("already been used") || t.includes("not yours")));
    const viewB = await gateway.getGatewayView(teamB.id);
    expect("team B's view counts only its own links", viewB?.linkedMembers === 0);
  }

  console.log("\nIP-restricted teams");
  {
    await prisma.team.update({ where: { id: teamA.id }, data: { ipAllowlist: ["10.0.0.0/8"] } });
    const mark = calls.length;
    const before = aiRequests.length;
    await deliver(gwA, msg(TG_OWNER, "hello"));
    expect("the bot stays silent on the assistant when the team has an IP allowlist", String(sentTo(mark, TG_OWNER)[0]?.body.text).includes("restricts access by IP") && aiRequests.length === before);
    expect("and deliverToTelegram refuses", (await deliverToTelegram(ownerA.id, teamA.id, "hi")).ok === false);
    await prisma.team.update({ where: { id: teamA.id }, data: { ipAllowlist: [] } });
  }

  console.log("\ndeliverToTelegram");
  {
    const mark = calls.length;
    const foreign = await prisma.aiProposal.create({
      data: { teamId: teamA.id, userId: adminA.id, sessionId: (await prisma.aiProposal.findUniqueOrThrow({ where: { id: proposalId } })).sessionId, command: "id", deviceIds: [devA.deviceId] },
    });
    const own = await prisma.aiProposal.create({
      data: { teamId: teamA.id, userId: ownerA.id, sessionId: foreign.sessionId, command: "uptime", deviceIds: [devA.deviceId] },
    });
    const r = await deliverToTelegram(ownerA.id, teamA.id, "Investigation: **web_a** disk at 97%", { proposalIds: [own.id, foreign.id] });
    const out = sentTo(mark, TG_OWNER);
    expect("delivers text and the member's own proposal card", r.ok && r.messages === 2 && out.length === 2);
    expect("another member's proposal is not attached", !out.some((c) => String(c.body.text).includes("<pre>id</pre>")));
    expect("an unlinked member is reported, not thrown", (await deliverToTelegram(viewerA.id, teamB.id, "x")).ok === false);
    const none = await createTeam(ownerB.id, `TG Test C ${suffix}`);
    const r3 = await deliverToTelegram(ownerB.id, none.id, "x");
    expect("a team without a bot is reported", !r3.ok && r3.reason === "no_gateway");
    await prisma.team.delete({ where: { id: none.id } });
  }

  console.log("\nEnding links");
  {
    await prisma.user.update({ where: { id: operatorA.id }, data: { sessionVersion: { increment: 1 } } });
    const mark = calls.length;
    await deliver(gwA, msg(TG_OPERATOR, "still there?"));
    expect("after 'sign out everywhere' the link is gone", !(await prisma.telegramLink.findFirst({ where: { teamId: teamA.id, userId: operatorA.id } })));
    expect("and the user is treated as a stranger", String(sentTo(mark, TG_OPERATOR)[0]?.body.text).includes("private"));
    await deliver(gwA, msg(TG_ADMIN, "/unlink"));
    expect("/unlink removes the link", !(await prisma.telegramLink.findFirst({ where: { teamId: teamA.id, userId: adminA.id } })));
    const unlinkVia = await prisma.auditLog.findMany({ where: { teamId: teamA.id, action: "TELEGRAM_UNLINKED" }, select: { metadata: true } });
    const vias = unlinkVia.map((u) => (u.metadata as { via?: string }).via).sort().join();
    expect(`unlinking is audited with its cause (${vias})`, vias === "session_revoked,telegram");
  }

  console.log("\nPoller");
  {
    const bA = bots.get(TOKEN_A)!;
    bA.fail429 = 1;
    const id = updateSeq++;
    bA.queue.push({ update_id: id, message: { message_id: 1, from: { id: 9300, is_bot: false }, chat: { id: 9300, type: "private" }, text: "hi" } });
    const mark = calls.length;
    const g1 = createTelegramGateway({ pollTimeoutSec: 1, lockWaitMs: 200 });
    const g2 = createTelegramGateway({ pollTimeoutSec: 1, lockWaitMs: 200 });
    await g1.tick();
    await g2.tick();
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline && !sentTo(mark, 9300).length) await sleep(100);
    expect("a 429 is waited out and polling continues", bA.hits429 === 1 && sentTo(mark, 9300).length === 1);
    await sleep(500);
    const row = await prisma.telegramGateway.findUniqueOrThrow({ where: { teamId: teamA.id } });
    expect("the offset is saved past the handled update", Number(row.updateOffset) === id + 1, `${row.updateOffset}`);
    expect("two gateway instances never poll one bot at once (Redis lock)", bA.maxPolling === 1, `max ${bA.maxPolling}`);

    bots.get(TOKEN_B)!.dead = true;
    const deadUntil = Date.now() + 10_000;
    let rowB = await prisma.telegramGateway.findUniqueOrThrow({ where: { teamId: teamB.id } });
    while (Date.now() < deadUntil && rowB.enabled) {
      await sleep(200);
      rowB = await prisma.telegramGateway.findUniqueOrThrow({ where: { teamId: teamB.id } });
    }
    expect("a revoked token disables that gateway with a reason, without crashing", !rowB.enabled && Boolean(rowB.lastError?.includes("rejected")));
    await g1.tick();
    await g2.tick();
    expect("team A's loops keep running (one polls, the other waits on the lock)", g1.running() === 1 && g2.running() === 1, `${g1.running()} + ${g2.running()}`);
    await Promise.all([g1.stop(2000), g2.stop(2000)]);
    expect("stop() ends the loops", g1.running() === 0 && g2.running() === 0);
  }

  console.log("\nThe token never leaves the server");
  {
    const secretA = TOKEN_A.split(":")[1]!;
    const secretB = TOKEN_B.split(":")[1]!;
    expect("no request body to Telegram contains a token", !rawBodies.some((b) => b.includes(secretA) || b.includes(secretB)));
    const audits = await prisma.auditLog.findMany({ where: { teamId: { in: [teamA.id, teamB.id] } }, select: { metadata: true } });
    expect("no audit entry contains a token", !JSON.stringify(audits).includes(secretA) && !JSON.stringify(audits).includes(secretB));
    expect("nothing logged contains a token", !captured.includes(secretA) && !captured.includes(secretB));
    const view = await gateway.getGatewayView(teamA.id);
    expect("the settings view never does", !JSON.stringify(view).includes(secretA));
  }

  // Cleanup
  await prisma.team.deleteMany({ where: { id: { in: [teamA.id, teamB.id] } } });
  await prisma.user.deleteMany({ where: { id: { in: [ownerA.id, adminA.id, operatorA.id, viewerA.id, ownerB.id] } } });

  console.log(`\n${failed === 0 ? "✓" : "✗"} ${passed} passed, ${failed} failed`);
  telegram.close();
  ai.close();
  await prisma.$disconnect();
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
