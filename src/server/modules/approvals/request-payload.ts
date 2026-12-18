import { z } from "zod";
import type { ApprovalPolicy } from "./policy";

/**
 * Kind-specific data stored in `CommandApprovalRequest.payload`, and the
 * human description of each kind for the approvals page and the API.
 *
 * Parsed with zod on the way out: the column is JSON, and a row written by an
 * older or newer server must not crash the page.
 */

/** How long an approved terminal request lets the requester open one shell. */
export const TERMINAL_GRANT_MINUTES = 15;

export type RequestKind =
  | "COMMAND"
  | "TERMINAL"
  | "FILE_PUSH"
  | "FILE_PULL"
  | "AGENT_UPDATE"
  | "POLICY_CHANGE"
  | "SCHEDULE";

const device = {
  /** Public device id. */
  deviceId: z.string(),
  /** The name when the request was made, for the approver to read. */
  deviceName: z.string(),
};

export const terminalPayloadSchema = z.object(device);

export const filePushPayloadSchema = z.object({
  ...device,
  remotePath: z.string(),
  mode: z.number().int().nullable(),
  fileName: z.string(),
  /** Staged upload in FILE_STORAGE_DIR. Server-only: never sent to a client. */
  storageKey: z.string(),
  size: z.number().int().nonnegative(),
  sha256: z.string(),
});

export const filePullPayloadSchema = z.object({ ...device, remotePath: z.string() });

export const agentUpdatePayloadSchema = z.object({
  ...device,
  from: z.string().nullable(),
  to: z.string(),
  arch: z.string(),
  sha256: z.string(),
});

const policySchema = z.object({
  mode: z.enum(["OFF", "CONDITIONAL", "ALL"]),
  patterns: z.array(z.string()),
  deviceThreshold: z.number().int().nullable(),
  ttlMinutes: z.number().int(),
  requireForTerminal: z.boolean(),
  requireForFilePush: z.boolean(),
  // Requests recorded before the setting existed held it on (the default).
  requireForAiProposals: z.boolean().default(true),
});

export const policyChangePayloadSchema = z.object({
  before: policySchema,
  after: policySchema,
  weakenings: z.array(z.string()),
});

/** What a SCHEDULE request activates, as it was when the request was made. */
export const schedulePayloadSchema = z.object({
  scheduleId: z.string(),
  action: z.enum(["create", "resume"]),
  name: z.string(),
  command: z.string(),
  cron: z.string(),
  groupId: z.string().nullable(),
  deviceIds: z.array(z.string()),
  patchScope: z.string().nullable(),
  timeoutMs: z.number().int(),
  maintenanceOnly: z.boolean(),
  /** Runs execute as this member. */
  creatorId: z.string(),
  /** Devices it reached when the request was made; approval covers no more. */
  targetCount: z.number().int().nonnegative(),
});

export type TerminalPayload = z.infer<typeof terminalPayloadSchema>;
export type SchedulePayload = z.infer<typeof schedulePayloadSchema>;
export type FilePushPayload = z.infer<typeof filePushPayloadSchema>;
export type FilePullPayload = z.infer<typeof filePullPayloadSchema>;
export type AgentUpdatePayload = z.infer<typeof agentUpdatePayloadSchema>;
export type PolicyChangePayload = z.infer<typeof policyChangePayloadSchema>;

// Keeps the stored snapshot and the live policy type in step.
type _PolicyMatches = PolicyChangePayload["before"] extends ApprovalPolicy
  ? ApprovalPolicy extends PolicyChangePayload["before"]
    ? true
    : never
  : never;
export const _policyMatches: _PolicyMatches = true;

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

const MODE_TEXT: Record<ApprovalPolicy["mode"], string> = {
  OFF: "off",
  CONDITIONAL: "risky commands and large fan-outs",
  ALL: "every command and action",
};

/** One line per setting, as the approver of a policy change reads it. */
export function describePolicy(p: ApprovalPolicy): string {
  const ai = `AI proposals held: ${p.requireForAiProposals || p.mode === "ALL" ? "yes" : "no"}`;
  if (p.mode !== "CONDITIONAL") return `mode: ${MODE_TEXT[p.mode]}; ${ai}; requests expire after ${p.ttlMinutes} min`;
  return [
    `mode: ${MODE_TEXT[p.mode]}`,
    `patterns: ${p.patterns.length ? p.patterns.map((x) => `"${x}"`).join(", ") : "none"}`,
    `device threshold: ${p.deviceThreshold ?? "none"}`,
    `terminals held: ${p.requireForTerminal ? "yes" : "no"}`,
    `file pushes held: ${p.requireForFilePush ? "yes" : "no"}`,
    ai,
    `requests expire after ${p.ttlMinutes} min`,
  ].join("; ");
}

export interface RequestDescription {
  /** "Open terminal on web-01", or the command itself for COMMAND. */
  title: string;
  /** Extra lines for the approver. */
  details: string[];
  /** Public device id for the single-device kinds. */
  deviceId: string | null;
  /** Client-safe, kind-specific fields (no staging key). */
  action: Record<string, unknown> | null;
}

/**
 * Describes a request for people. Never returns the staging key of a push.
 * Falls back to the stored summary when the payload does not parse.
 */
export function describeRequest(request: {
  kind: RequestKind;
  command: string;
  payload: unknown;
}): RequestDescription {
  const fallback: RequestDescription = {
    title: request.command,
    details: [],
    deviceId: null,
    action: null,
  };
  switch (request.kind) {
    case "COMMAND":
      return fallback;
    case "TERMINAL": {
      const p = terminalPayloadSchema.safeParse(request.payload);
      if (!p.success) return fallback;
      return {
        title: `Open terminal on ${p.data.deviceName}`,
        details: [
          `Approval lets the requester open one root shell on this device within ${TERMINAL_GRANT_MINUTES} minutes. You will not get the shell.`,
        ],
        deviceId: p.data.deviceId,
        action: { deviceId: p.data.deviceId },
      };
    }
    case "FILE_PUSH": {
      const p = filePushPayloadSchema.safeParse(request.payload);
      if (!p.success) return fallback;
      const d = p.data;
      return {
        title: `Push file ${d.remotePath} (${formatBytes(d.size)}, sha256 ${d.sha256.slice(0, 12)}…) to ${d.deviceName}`,
        details: [
          `Uploaded as ${d.fileName}`,
          `sha256 ${d.sha256}`,
          ...(d.mode !== null ? [`mode ${d.mode.toString(8).padStart(3, "0")}`] : []),
          "An existing file at that path is replaced.",
        ],
        deviceId: d.deviceId,
        action: {
          deviceId: d.deviceId,
          remotePath: d.remotePath,
          size: d.size,
          sha256: d.sha256,
          mode: d.mode,
          fileName: d.fileName,
        },
      };
    }
    case "FILE_PULL": {
      const p = filePullPayloadSchema.safeParse(request.payload);
      if (!p.success) return fallback;
      return {
        title: `Fetch file ${p.data.remotePath} from ${p.data.deviceName}`,
        details: ["The file can then be downloaded by members who can transfer files."],
        deviceId: p.data.deviceId,
        action: { deviceId: p.data.deviceId, remotePath: p.data.remotePath },
      };
    }
    case "AGENT_UPDATE": {
      const p = agentUpdatePayloadSchema.safeParse(request.payload);
      if (!p.success) return fallback;
      const d = p.data;
      return {
        title: `Update agent ${d.from ?? "?"} → ${d.to} on ${d.deviceName}`,
        details: [`Signed release for ${d.arch}, sha256 ${d.sha256.slice(0, 12)}…`],
        deviceId: d.deviceId,
        action: { deviceId: d.deviceId, from: d.from, to: d.to, arch: d.arch, sha256: d.sha256 },
      };
    }
    case "SCHEDULE": {
      const p = schedulePayloadSchema.safeParse(request.payload);
      if (!p.success) return fallback;
      const d = p.data;
      return {
        title: `${d.action === "create" ? "Start" : "Resume"} schedule "${d.name}" (${d.cron} UTC)`,
        details: [
          d.patchScope ? `Patch run: ${d.command}` : `Command: ${d.command}`,
          `Targets: ${d.groupId ? "a group" : "fixed devices"}, ${d.targetCount} device${d.targetCount === 1 ? "" : "s"} now`,
          ...(d.maintenanceOnly ? ["Only inside maintenance windows"] : []),
          "Every run executes unattended as the schedule's creator, without a further approval. It pauses for a new approval if its targets grow beyond this count.",
        ],
        deviceId: null,
        action: {
          scheduleId: d.scheduleId,
          name: d.name,
          cron: d.cron,
          command: d.command,
          patchScope: d.patchScope,
          targetCount: d.targetCount,
        },
      };
    }
    case "POLICY_CHANGE": {
      const p = policyChangePayloadSchema.safeParse(request.payload);
      if (!p.success) return fallback;
      return {
        title: "Weaken the team's approval policy",
        details: [
          ...p.data.weakenings.map((w) => `Weakens: ${w}`),
          `Now: ${describePolicy(p.data.before)}`,
          `Proposed: ${describePolicy(p.data.after)}`,
        ],
        deviceId: null,
        action: { before: p.data.before, after: p.data.after, weakenings: p.data.weakenings },
      };
    }
  }
}
