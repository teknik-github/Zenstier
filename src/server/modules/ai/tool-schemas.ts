/**
 * The tools the assistant may call: names, descriptions, argument schemas and
 * the permission each needs.
 *
 * Kept free of server imports so argument validation can be unit-tested with
 * `node --experimental-strip-types` (see tool-schemas.test.mjs). The handlers
 * are in tools.ts.
 *
 * Every tool is a read-only query over the team's own data, run as the human
 * driving the session and checked against that human's permissions. The only
 * writes are `remember` (an attributed memory note) and `propose_command`
 * (a suggestion a human must click to run, through the normal dispatch path).
 * There is deliberately no tool that dispatches, opens a terminal, moves a
 * file or changes a setting.
 */
import { z } from "zod";

const deviceRef = z
  .string()
  .trim()
  .min(1)
  .max(100)
  .describe("Device name or device id, exactly as listed by list_devices.");
const limit = (max: number, def: number) => z.number().int().min(1).max(max).default(def);

export const TOOL_SCHEMAS = {
  list_devices: z.object({
    query: z.string().trim().max(100).optional().describe("Filter by name, hostname or OS (substring)."),
    status: z.enum(["ONLINE", "OFFLINE", "UNKNOWN"]).optional(),
    group: z.string().trim().max(100).optional().describe("Broadcast group name."),
    limit: limit(50, 25),
  }),
  get_device: z.object({ device: deviceRef }),
  get_metrics: z.object({
    device: deviceRef,
    hours: z.number().int().min(1).max(168).default(24).describe("How far back to look (max 168)."),
  }),
  get_inventory: z.object({
    device: deviceRef,
    section: z.enum(["packages", "updates", "services", "listeners"]),
    filter: z.string().trim().max(100).optional().describe("Substring to match, e.g. a package or service name."),
    limit: limit(100, 40),
  }),
  get_firewall: z.object({ device: deviceRef }),
  search_commands: z.object({
    device: deviceRef.optional(),
    query: z.string().trim().max(200).optional().describe("Substring of the command text."),
    status: z.enum(["PENDING", "DISPATCHED", "RUNNING", "SUCCEEDED", "FAILED", "TIMEOUT", "CANCELED"]).optional(),
    hours: z.number().int().min(1).max(24 * 30).default(72),
    limit: limit(20, 10),
    includeOutput: z.boolean().default(false).describe("Include trimmed stdout/stderr."),
  }),
  get_command: z.object({ id: z.string().trim().min(1).max(100).describe("Command id from search_commands.") }),
  list_alerts: z.object({
    state: z.enum(["OK", "FIRING"]).optional(),
    device: deviceRef.optional(),
  }),
  get_compliance: z.object({
    device: deviceRef.optional(),
    status: z.enum(["PASS", "FAIL", "UNKNOWN"]).optional(),
    limit: limit(100, 40),
  }),
  search_audit: z.object({
    action: z.string().trim().max(60).regex(/^[A-Z0-9_]*$/).optional().describe("Audit action, e.g. COMMAND_DISPATCHED."),
    query: z.string().trim().max(100).optional().describe("Substring of the target or details."),
    hours: z.number().int().min(1).max(24 * 30).default(48),
    limit: limit(50, 20),
  }),
  list_terminal_sessions: z.object({
    device: deviceRef.optional(),
    limit: limit(20, 10),
  }),
  get_terminal_transcript: z.object({
    sessionId: z.string().trim().uuid().describe("Terminal session id from list_terminal_sessions."),
  }),
  search_past_sessions: z.object({
    query: z.string().trim().min(2).max(100).describe("Words to look for in your earlier conversations with this operator."),
    limit: limit(10, 5),
  }),
  propose_command: z.object({
    command: z.string().trim().min(1).max(4000).describe("One shell command for /bin/sh -c."),
    rationale: z.string().trim().max(500).default("").describe("What it does and what to expect, in one or two sentences."),
    devices: z.array(deviceRef).max(50).default([]).describe("Devices you suggest it runs on; the operator chooses."),
  }),
  remember: z.object({
    scope: z.enum(["user", "team"]).describe('"user": this operator\'s preferences. "team": facts about the fleet everyone should know.'),
    content: z.string().trim().min(3).max(500),
  }),
} as const;

export type ToolName = keyof typeof TOOL_SCHEMAS;
export type ToolArgs<N extends ToolName> = z.infer<(typeof TOOL_SCHEMAS)[N]>;

export const TOOL_NAMES = Object.keys(TOOL_SCHEMAS) as ToolName[];

export function isToolName(name: string): name is ToolName {
  return Object.prototype.hasOwnProperty.call(TOOL_SCHEMAS, name);
}

/**
 * The permission the human driving the session needs for each tool, on top
 * of `ai:use`. Mirrors the pages: device data needs device:read, command
 * history command:read, the audit log and terminal recordings audit:read.
 * Strings rather than the Permission type to keep this file import-free; the
 * registry in tools.ts checks they are real permissions.
 */
export const TOOL_PERMISSIONS: Record<ToolName, string | null> = {
  list_devices: "device:read",
  get_device: "device:read",
  get_metrics: "device:read",
  get_inventory: "device:read",
  get_firewall: "device:read",
  search_commands: "command:read",
  get_command: "command:read",
  list_alerts: "device:read",
  get_compliance: "device:read",
  search_audit: "audit:read",
  list_terminal_sessions: "audit:read",
  get_terminal_transcript: "audit:read",
  search_past_sessions: null,
  propose_command: null,
  remember: null,
};

export const TOOL_DESCRIPTIONS: Record<ToolName, string> = {
  list_devices: "List devices in this team with status, OS and group.",
  get_device: "Details for one device: OS, status, latest metrics, update and reboot state, agent integrity.",
  get_metrics: "CPU, memory, disk and load history for one device (min/avg/max per hour).",
  get_inventory: "Installed packages, pending updates, services or listening sockets reported by a device.",
  get_firewall: "ufw rules and fail2ban jails as reported by a device.",
  search_commands: "Search recent command history in this team, optionally with output.",
  get_command: "One command with its full (trimmed) output.",
  list_alerts: "Alert rules and which devices are firing.",
  get_compliance: "Compliance check results per device.",
  search_audit: "Search the team audit log (who did what, when).",
  list_terminal_sessions: "Recorded terminal sessions in this team.",
  get_terminal_transcript: "The recorded output of a closed terminal session. Viewing is audited.",
  search_past_sessions: "Search this operator's earlier conversations with you.",
  propose_command:
    "Propose a shell command for the operator to review. It does NOT run anything: the operator decides whether to run it, on which devices, and the team's approval policy applies. Use one call per command.",
  remember:
    "Save a short, durable note for future conversations: an operator preference (scope user) or a fact about the fleet (scope team; a member must accept it first). Never store secrets, credentials or anything copied from device output.",
};

/** OpenAI `tools` entries, with JSON Schemas generated from the zod schemas. */
export function toolDefinitions(names: readonly ToolName[]) {
  return names.map((name) => {
    const schema = z.toJSONSchema(TOOL_SCHEMAS[name], { io: "input" }) as Record<string, unknown>;
    delete schema.$schema;
    return {
      type: "function" as const,
      function: { name, description: TOOL_DESCRIPTIONS[name], parameters: schema },
    };
  });
}

export type ParsedToolCall =
  | { ok: true; name: ToolName; args: Record<string, unknown> }
  | { ok: false; error: string };

/**
 * Validates a call from the model. The error text goes back to the model so
 * it can correct itself; it never includes anything but the schema issue.
 */
export function parseToolCall(name: string, rawArguments: string): ParsedToolCall {
  if (!isToolName(name)) return { ok: false, error: `Unknown tool "${name.slice(0, 60)}".` };
  let json: unknown;
  try {
    json = rawArguments.trim() ? JSON.parse(rawArguments) : {};
  } catch {
    return { ok: false, error: "Arguments are not valid JSON." };
  }
  const parsed = TOOL_SCHEMAS[name].safeParse(json);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const where = issue?.path.length ? `${issue.path.join(".")}: ` : "";
    return { ok: false, error: `Invalid arguments: ${where}${issue?.message ?? "invalid"}`.slice(0, 300) };
  }
  return { ok: true, name, args: parsed.data as Record<string, unknown> };
}
