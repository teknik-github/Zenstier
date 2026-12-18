/**
 * Turns an audit row into a sentence a person can read.
 *
 * Rows store internal ids so they stay correct when things are renamed, but a
 * raw cuid tells an operator nothing. The metadata captured at write time
 * carries the human-facing names, so the UI reads from that and falls back to
 * the id only when there is nothing better.
 */
export interface AuditEntryLike {
  action: string;
  targetType: string | null;
  targetId: string | null;
  metadata: unknown;
}

function meta(entry: AuditEntryLike): Record<string, unknown> {
  return entry.metadata && typeof entry.metadata === "object"
    ? (entry.metadata as Record<string, unknown>)
    : {};
}

/** Prisma cuid: 'c' followed by 24 lowercase alphanumerics. */
const INTERNAL_ID = /^c[a-z0-9]{24}$/;

/**
 * Reads a display string, rejecting anything that is plainly an internal id.
 *
 * Audit rows are append-only and never rewritten, so entries written before a
 * field carried human names still hold raw ids. Those degrade to "a group"
 * rather than showing a cuid the reader cannot act on.
 */
function str(value: unknown): string | null {
  if (typeof value !== "string" || !value.trim()) return null;
  if (INTERNAL_ID.test(value)) return null;
  return value;
}

const ACTION_LABELS: Record<string, string> = {
  USER_REGISTERED: "Account created",
  USER_LOGIN: "Signed in",
  USER_LOGIN_FAILED: "Failed sign-in",
  USER_2FA_ENABLED: "Two-factor enabled",
  USER_2FA_DISABLED: "Two-factor disabled",
  USER_2FA_RECOVERY_USED: "Recovery code used",
  USER_STEP_UP: "Confirmed with a code",
  DEVICE_ENROLLED: "Device enrolled",
  DEVICE_DELETED: "Device deleted",
  DEVICE_STATUS_CHANGED: "Device status changed",
  TOKEN_CREATED: "Enrollment token issued",
  TOKEN_REVOKED: "Credentials revoked",
  COMMAND_DISPATCHED: "Command dispatched",
  COMMAND_COMPLETED: "Command completed",
  COMMAND_RATE_LIMITED: "Command rate limited",
  TEAM_CREATED: "Team created",
  TEAM_MEMBER_INVITED: "Member invited",
  TEAM_MEMBER_JOINED: "Member joined",
  TEAM_MEMBER_REMOVED: "Member removed",
  TEAM_MEMBER_ROLE_CHANGED: "Member role changed",
  TEAM_ROLE_CREATED: "Role created",
  TEAM_ROLE_UPDATED: "Role updated",
  TEAM_ROLE_DELETED: "Role deleted",
  TEAM_INVITE_REVOKED: "Invite revoked",
  TEAM_SETTINGS_UPDATED: "Team settings updated",
  TEAM_DELETED: "Team deleted",
  DEVICE_GROUP_CREATED: "Broadcast group created",
  DEVICE_GROUP_UPDATED: "Broadcast group changed",
  DEVICE_GROUP_DELETED: "Broadcast group deleted",
  AI_CONSULTED: "AI console used",
  SCHEDULE_CREATED: "Schedule created",
  SCHEDULE_UPDATED: "Schedule updated",
  SCHEDULE_DELETED: "Schedule deleted",
  SCHEDULE_RAN: "Schedule ran",
  ALERT_RULE_CREATED: "Alert rule created",
  ALERT_RULE_UPDATED: "Alert rule updated",
  ALERT_RULE_DELETED: "Alert rule deleted",
  ALERT_FIRED: "Alert fired",
  API_TOKEN_CREATED: "API token created",
  API_TOKEN_REVOKED: "API token revoked",
  USER_SSO_LINKED: "Single sign-on linked",
  FILE_TRANSFER_REQUESTED: "File transfer",
  FILE_DOWNLOADED: "File downloaded",
  AGENT_UPDATE_REQUESTED: "Agent update",
  TERMINAL_OPENED: "Terminal opened",
  TERMINAL_CLOSED: "Terminal closed",
  AUDIT_EXPORTED: "Audit log exported",
  AUDIT_SINK_CREATED: "Audit stream added",
  AUDIT_SINK_UPDATED: "Audit stream changed",
  AUDIT_SINK_DELETED: "Audit stream removed",
  COMPLIANCE_RULE_CREATED: "Compliance rule created",
  COMPLIANCE_RULE_UPDATED: "Compliance rule updated",
  COMPLIANCE_RULE_DELETED: "Compliance rule deleted",
  SCRIPT_CREATED: "Script created",
  SCRIPT_UPDATED: "Script updated",
  SCRIPT_ARCHIVED: "Script archived",
  SCRIPT_RESTORED: "Script restored",
  COMMAND_APPROVAL_REQUESTED: "Approval requested",
  COMMAND_APPROVAL_APPROVED: "Request approved",
  COMMAND_APPROVAL_REJECTED: "Request rejected",
  COMMAND_APPROVAL_EXPIRED: "Approval expired",
  COMMAND_APPROVAL_CANCELLED: "Approval request cancelled",
  TERMINAL_REPLAYED: "Terminal recording viewed",
  AGENT_ROLLOUT_CREATED: "Agent rollout started",
  AGENT_ROLLOUT_PAUSED: "Agent rollout paused",
  AGENT_ROLLOUT_RESUMED: "Agent rollout resumed",
  AGENT_ROLLOUT_CANCELLED: "Agent rollout cancelled",
  AGENT_ROLLOUT_COMPLETED: "Agent rollout completed",
  AGENT_ROLLOUT_FAILED: "Agent rollout halted",
  APPROVAL_POLICY_UNREVIEWED: "Approval policy weakened without a second approver",
  SCHEDULE_PAUSED_BY_POLICY: "Schedule paused by approval policy",
  SCHEDULE_PAUSED: "Schedule paused before a run",
  ACCESS_DENIED_IP: "Access denied by IP restriction",
  TEAM_IP_POLICY_UPDATED: "IP restrictions changed",
  TEAM_IP_POLICY_RESET: "IP restrictions cleared from the command line",
  USER_ACCOUNT_LOCKED: "Account locked after failed sign-ins",
  USER_ACCOUNT_UNLOCKED: "Account unlocked",
  USER_SESSIONS_REVOKED: "Signed out of all sessions",
  AGENT_UPDATE_ROLLED_BACK: "Agent update rolled back automatically",
  DEVICE_CREDENTIAL_ROTATION_REQUESTED: "Credential rotation requested",
  DEVICE_CREDENTIAL_ROTATED: "Credential rotated",
  DEVICE_CREDENTIAL_ROTATION_FAILED: "Credential rotation failed",
  DEVICE_TAMPER_SUSPECTED: "Agent tamper suspected",
  DEVICE_TAMPER_ACKNOWLEDGED: "Agent integrity baseline accepted",
  DEVICE_IP_CHANGED: "Device connected from a new address",
  DEVICE_CONNECTION_BLOCKED: "Device connection refused by address",
  DEVICE_IP_POLICY_UPDATED: "Device address restriction changed",
  AI_MEMORY_CREATED: "AI memory note added",
  AI_MEMORY_UPDATED: "AI memory note changed",
  AI_MEMORY_DELETED: "AI memory note deleted",
  AI_PROPOSAL_RUN: "AI-proposed command run",
  AI_SETTINGS_UPDATED: "AI settings changed",
  AI_QUOTA_EXCEEDED: "AI token quota reached",
  TELEGRAM_GATEWAY_CONFIGURED: "Telegram bot connected",
  TELEGRAM_GATEWAY_REMOVED: "Telegram bot removed",
  TELEGRAM_LINKED: "Telegram account linked",
  TELEGRAM_UNLINKED: "Telegram account unlinked",
  AI_INVESTIGATION_RUN: "AI investigated an alert",
  AI_INVESTIGATION_SKIPPED: "AI alert investigation skipped",
  AI_TASK_CREATED: "AI task created",
  AI_TASK_UPDATED: "AI task changed",
  AI_TASK_DELETED: "AI task deleted",
  AI_TASK_RUN: "AI task ran",
  RUNBOOK_PROPOSED: "Runbook drafted by the assistant",
  RUNBOOK_ACCEPTED: "Runbook draft accepted",
  RUNBOOK_REJECTED: "Runbook draft rejected",
  RUNBOOK_UPDATED: "Runbook saved",
  RUNBOOK_DELETED: "Runbook deleted",
  MAINTENANCE_WINDOW_CREATED: "Maintenance window created",
  MAINTENANCE_WINDOW_UPDATED: "Maintenance window changed",
  MAINTENANCE_WINDOW_DELETED: "Maintenance window deleted",
  ALERT_SUPPRESSED: "Alert held back by maintenance",
  SCHEDULE_RUN_SKIPPED: "Schedule run skipped",
  VULN_IGNORED: "Vulnerability risk accepted",
  VULN_IGNORE_REMOVED: "Vulnerability ignore removed",
  DEVICE_LOGS_QUERIED: "Device logs read",
  DEVICE_LOGS_FOLLOWED: "Device logs followed live",
  HOST_ACCESS_KEY_ADDED: "SSH key added on a device",
  HOST_ACCESS_KEY_REMOVED: "SSH key removed on a device",
  HOST_ACCESS_SUDO_GRANTED: "Sudo granted on a device",
  HOST_ACCESS_SUDO_REVOKED: "Sudo revoked on a device",
  HOST_ACCESS_USER_ADDED: "Local account created on a device",
  HOST_ACCESS_USER_REMOVED: "Local account deleted on a device",
};

/** Event alerts carry a sentence instead of a value. */
const EVENT_ALERT_METRICS = new Set([
  "NEW_DEVICE_IP",
  "DEVICE_IP_BLOCKED",
  "VULNERABILITY",
  "SSH_KEY_ADDED",
  "SUDO_GRANTED",
  "LOCAL_USER_ADDED",
]);

function clip(text: string | null, n = 60): string | null {
  return text && text.length > n ? `${text.slice(0, n)}…` : text;
}

/** "team note: …" or "personal note: …" for AI memory entries. */
function memoryNote(m: Record<string, unknown>): string {
  const scope = m.scope === "TEAM" ? "team note" : "personal note";
  return `${scope}: ${clip(str(m.content)) ?? "a note"}`;
}

const IP_DENY_REASONS: Record<string, string> = {
  blocked: "blocked address",
  not_listed: "not on the allowlist",
  unverified: "address could not be verified",
};

const IP_DENY_SCOPES: Record<string, string> = {
  instance: "server blocklist",
  team: "team list",
  token: "token list",
  enrollment: "enrollment token list",
};

function ipListSummary(m: Record<string, unknown>): string {
  const count = (v: unknown) => (Array.isArray(v) ? v.length : 0);
  const allow = count(m.allowlist);
  const block = count(m.blocklist);
  return [
    allow ? `allow ${allow} range${allow === 1 ? "" : "s"}` : "allow any address",
    block ? `block ${block}` : null,
  ]
    .filter(Boolean)
    .join(" · ");
}

const APPROVAL_KIND_NAMES: Record<string, string> = {
  TERMINAL: "terminal",
  FILE_PUSH: "file push",
  FILE_PULL: "file pull",
  AGENT_UPDATE: "agent update",
  POLICY_CHANGE: "policy change",
  SCHEDULE: "schedule",
};

/** "CONDITIONAL → ALL" for an approval policy change, or null. */
function policyChange(m: Record<string, unknown>): string | null {
  const mode = (v: unknown) =>
    v && typeof v === "object" ? str((v as Record<string, unknown>).mode) : null;
  const before = mode(m.before);
  const after = mode(m.after);
  if (!before || !after) return null;
  return before === after ? `approval policy (${after})` : `approval policy ${before} → ${after}`;
}

/** "script deploy v3 (env=prod)" for a dispatch that ran a saved script. */
function scriptRun(value: unknown): string | null {
  if (!value || typeof value !== "object") return null;
  const s = value as Record<string, unknown>;
  const name = str(s.name);
  if (!name) return null;
  const version = typeof s.version === "number" ? ` v${s.version}` : "";
  const params =
    s.parameters && typeof s.parameters === "object"
      ? Object.entries(s.parameters as Record<string, unknown>)
          .filter(([, v]) => typeof v === "string" && v !== "")
          .map(([k, v]) => `${k}=${v}`)
          .join(" ")
      : "";
  const args = params.length > 60 ? `${params.slice(0, 60)}…` : params;
  return `script ${name}${version}${args ? ` (${args})` : ""}`;
}

export function auditLabel(action: string): string {
  return ACTION_LABELS[action] ?? action.toLowerCase().replace(/_/g, " ");
}

/** A short, human phrase describing what the entry affected. */
export function auditDetail(entry: AuditEntryLike): string {
  const m = meta(entry);

  switch (entry.action) {
    case "DEVICE_GROUP_CREATED":
    case "DEVICE_GROUP_DELETED":
      return str(m.name) ?? "a group";

    case "DEVICE_GROUP_UPDATED": {
      const device = str(m.device) ?? str(m.deviceId);
      const to = str(m.to);
      const from = str(m.from);
      if (device && to) return `${device} → ${to}`;
      if (device && from) return `${device} removed from ${from}`;
      if (device) return `${device} ungrouped`;
      return str(m.name) ?? "a group";
    }

    case "TOKEN_CREATED":
    case "TOKEN_REVOKED":
    case "DEVICE_ENROLLED":
    case "DEVICE_DELETED":
      return str(m.deviceId) ?? str(m.name) ?? "a device";

    case "COMMAND_DISPATCHED": {
      const command = str(m.command);
      const targets = Array.isArray(m.deviceIds) ? m.deviceIds.length : 0;
      const script = scriptRun(m.script);
      if (script) {
        const via = m.via === "api" ? " · via API" : "";
        return targets
          ? `${script} · ${targets} device${targets === 1 ? "" : "s"}${via}`
          : `${script}${via}`;
      }
      // Patch runs carry a generated script; name what it does instead.
      if (m.patch === "security" || m.patch === "all") {
        const what = m.patch === "security" ? "security updates" : "all updates";
        return `patch: ${what} · ${targets} device${targets === 1 ? "" : "s"}`;
      }
      // Firewall changes too: the description says what the script does.
      const firewall = str(m.firewall);
      if (firewall) {
        const approved = typeof m.approvalRequestId === "string" ? " · approved" : "";
        return `firewall: ${firewall.length > 80 ? `${firewall.slice(0, 80)}…` : firewall} · ${targets} device${targets === 1 ? "" : "s"}${approved}`;
      }
      // Likewise SSH key and account changes.
      const hostAccess = str(m.hostAccess);
      if (hostAccess) {
        const approved = typeof m.approvalRequestId === "string" ? " · approved" : "";
        return `access: ${clip(hostAccess, 80)} · ${targets} device${targets === 1 ? "" : "s"}${approved}`;
      }
      if (command) {
        const shortened =
          command.length > 60 ? `${command.slice(0, 60)}…` : command;
        const via =
          (m.via === "api" ? " · via API" : "") +
          (m.ai && typeof m.ai === "object" ? " · AI proposal" : "") +
          (typeof m.approvalRequestId === "string" ? " · approved" : "");
        return targets
          ? `${shortened} · ${targets} device${targets === 1 ? "" : "s"}${via}`
          : `${shortened}${via}`;
      }
      return "a command";
    }

    case "COMMAND_APPROVAL_REQUESTED":
    case "COMMAND_APPROVAL_APPROVED":
    case "COMMAND_APPROVAL_REJECTED":
    case "COMMAND_APPROVAL_EXPIRED":
    case "COMMAND_APPROVAL_CANCELLED": {
      // A held firewall or access change: its description, not the script's header.
      const command = str(m.firewall)
        ? `firewall: ${str(m.firewall)}`
        : str(m.hostAccess)
          ? `access: ${str(m.hostAccess)}`
          : str(m.command);
      const shortened =
        command && command.length > 60 ? `${command.slice(0, 60)}…` : command;
      const targets = Array.isArray(m.deviceIds) ? m.deviceIds.length : 0;
      const kind = typeof m.kind === "string" ? APPROVAL_KIND_NAMES[m.kind] : undefined;
      const parts = [
        kind ? `${kind}: ${shortened ?? "a request"}` : (shortened ?? "a command"),
        targets ? `${targets} device${targets === 1 ? "" : "s"}` : null,
        str(m.note) ? `“${str(m.note)}”` : null,
        m.via === "api" ? "via API" : null,
        m.channel === "telegram" ? "via Telegram" : null,
        m.ai && typeof m.ai === "object" ? "AI proposal" : null,
      ];
      return parts.filter(Boolean).join(" · ");
    }

    case "COMMAND_RATE_LIMITED": {
      const wait = m.retryAfterMs;
      return typeof wait === "number"
        ? `retry in ${Math.ceil(wait / 1000)}s`
        : "throttled";
    }

    case "API_TOKEN_CREATED":
    case "API_TOKEN_REVOKED":
      return str(m.name) ?? "a token";

    case "USER_LOGIN":
      return m.via === "sso" ? `via ${str(m.provider) ?? "SSO"}` : (entry.targetType ?? "");

    case "USER_SSO_LINKED":
      return str(m.provider) ?? "SSO";

    case "FILE_TRANSFER_REQUESTED": {
      const p = str(m.path) ?? "a file";
      return m.direction === "PUSH" ? `→ ${p}` : `← ${p}`;
    }

    case "FILE_DOWNLOADED":
      return str(m.path) ?? "a file";

    case "TERMINAL_CLOSED": {
      const sec = typeof m.durationSec === "number" ? m.durationSec : null;
      const length = sec === null ? "" : sec < 60 ? `${sec}s` : `${Math.round(sec / 60)} min`;
      return [str(entry.targetId), length, str(m.reason)].filter(Boolean).join(" · ");
    }

    case "TERMINAL_REPLAYED": {
      const how =
        m.format === "cast"
          ? "downloaded .cast"
          : m.format === "log"
            ? "downloaded transcript"
            : m.format === "ai"
              ? "read by the AI assistant"
              : "replayed";
      const whose = str(m.sessionUser);
      return [str(m.device) ?? str(entry.targetId), whose ? `session of ${whose}` : null, how]
        .filter(Boolean)
        .join(" · ");
    }

    case "AGENT_UPDATE_REQUESTED":
      return `${str(m.from) ?? "?"} → ${str(m.to) ?? "?"}`;

    case "AGENT_ROLLOUT_CREATED": {
      const all =
        m.versions && typeof m.versions === "object"
          ? Object.values(m.versions as Record<string, unknown>)
          : [];
      const versions = [...new Set(all.filter((v) => typeof v === "string"))].join(", ");
      const n = typeof m.devices === "number" ? m.devices : null;
      return [
        versions ? `to ${versions}` : null,
        str(m.scope),
        n !== null ? `${n} device${n === 1 ? "" : "s"}` : null,
        typeof m.canary === "number" ? `canary ${m.canary}` : null,
      ]
        .filter(Boolean)
        .join(" · ") || "a rollout";
    }

    case "AGENT_UPDATE_ROLLED_BACK":
      return [
        str(m.device) ?? str(entry.targetId),
        `${str(m.from) ?? "?"} → back to ${str(m.to) ?? "?"}`,
        str(m.reason),
      ]
        .filter(Boolean)
        .join(" · ");

    case "AGENT_ROLLOUT_PAUSED":
    case "AGENT_ROLLOUT_RESUMED":
      return str(m.scope) ?? "a rollout";

    case "AGENT_ROLLOUT_CANCELLED": {
      const n = typeof m.notSent === "number" ? m.notSent : null;
      return [str(m.scope), n ? `${n} not sent` : null].filter(Boolean).join(" · ") || "a rollout";
    }

    case "AGENT_ROLLOUT_COMPLETED":
    case "AGENT_ROLLOUT_FAILED": {
      const n = (k: string) => (typeof m[k] === "number" ? (m[k] as number) : 0);
      return [
        str(m.scope),
        `${n("succeeded")} updated, ${n("failed")} failed, ${n("skipped")} skipped`,
        str(m.reason),
      ]
        .filter(Boolean)
        .join(" · ");
    }
    case "TEAM_SETTINGS_UPDATED": {
      if (m.credentialRotationDays && typeof m.credentialRotationDays === "object") {
        const to = (m.credentialRotationDays as Record<string, unknown>).to;
        return typeof to === "number"
          ? `automatic credential rotation every ${to} day${to === 1 ? "" : "s"}`
          : "automatic credential rotation off";
      }
      const change = policyChange(m);
      const approved = typeof m.approvalRequestId === "string" ? " · approved" : "";
      return change ? `${change}${approved}` : (str(m.name) ?? "the team");
    }

    case "APPROVAL_POLICY_UNREVIEWED": {
      const weakenings = Array.isArray(m.weakenings)
        ? m.weakenings.filter((w): w is string => typeof w === "string")
        : [];
      return [policyChange(m) ?? "approval policy", ...weakenings].join(" · ");
    }

    case "SCHEDULE_PAUSED_BY_POLICY":
      return str(m.name) ?? "a schedule";

    case "SCHEDULE_PAUSED":
      return [str(m.name) ?? "a schedule", str(m.reason)].filter(Boolean).join(" · ");

    case "ACCESS_DENIED_IP": {
      const reason = typeof m.reason === "string" ? IP_DENY_REASONS[m.reason] : undefined;
      const scope = typeof m.scope === "string" ? IP_DENY_SCOPES[m.scope] : undefined;
      return [
        str(m.ip) ?? "unknown address",
        reason,
        scope,
        m.via === "api" ? `via API${str(m.tokenName) ? ` (${str(m.tokenName)})` : ""}` : null,
        m.via === "enrollment" ? "enrollment" : null,
      ]
        .filter(Boolean)
        .join(" · ");
    }

    case "TEAM_IP_POLICY_UPDATED":
    case "TEAM_IP_POLICY_RESET":
      return ipListSummary(m) + (m.confirmedLockout === true ? " · saver's own address excluded" : "");

    case "USER_ACCOUNT_LOCKED": {
      const minutes = typeof m.minutes === "number" ? ` for ${m.minutes} min` : "";
      return `${str(m.email) ?? "an account"}${minutes}`;
    }

    case "USER_ACCOUNT_UNLOCKED":
      return str(m.email) ?? "an account";

    case "USER_SESSIONS_REVOKED":
      return "every browser signed out";

    case "DEVICE_CREDENTIAL_ROTATION_REQUESTED":
      if (m.all === true) {
        const n = typeof m.count === "number" ? m.count : 0;
        return `all devices (${n})`;
      }
      return str(m.name) ?? str(m.deviceId) ?? "a device";

    case "DEVICE_CREDENTIAL_ROTATED":
    case "DEVICE_CREDENTIAL_ROTATION_FAILED": {
      const device = str(m.deviceId) ?? "a device";
      const how = m.automatic === true ? " (automatic)" : "";
      const error = entry.action === "DEVICE_CREDENTIAL_ROTATION_FAILED" ? str(m.error) : null;
      return `${device}${how}${error ? `: ${error}` : ""}`;
    }

    case "DEVICE_TAMPER_SUSPECTED":
    case "DEVICE_TAMPER_ACKNOWLEDGED": {
      const device = str(m.name) ?? str(m.deviceId) ?? "a device";
      const reasons = Array.isArray(m.reasons)
        ? m.reasons.filter((r): r is string => typeof r === "string")
        : [];
      if (entry.action === "DEVICE_TAMPER_ACKNOWLEDGED") {
        return reasons.length ? `${device} (was: ${reasons.join("; ")})` : device;
      }
      return reasons.length ? `${device}: ${reasons.join("; ")}` : device;
    }

    case "HOST_ACCESS_KEY_ADDED":
    case "HOST_ACCESS_KEY_REMOVED":
    case "HOST_ACCESS_SUDO_GRANTED":
    case "HOST_ACCESS_SUDO_REVOKED":
    case "HOST_ACCESS_USER_ADDED":
    case "HOST_ACCESS_USER_REMOVED": {
      // Written with the sentence; device-reported text, so clipped.
      const more = typeof m.more === "number" ? ` (and ${m.more} more change${m.more === 1 ? "" : "s"})` : "";
      return `${clip(str(m.detail), 160) ?? str(m.name) ?? "a device"}${more}`;
    }

    case "DEVICE_IP_CHANGED": {
      const device = str(m.name) ?? str(m.deviceId) ?? "a device";
      const was = str(m.previousIp);
      return `${device}: ${str(m.ip) ?? "unknown address"}${was ? ` (was ${was})` : ""}`;
    }

    case "DEVICE_CONNECTION_BLOCKED": {
      const device = str(m.name) ?? str(m.deviceId) ?? "a device";
      return [
        device,
        str(m.ip) ?? "unknown address",
        m.channel === "http" ? "agent HTTP" : "broker",
        m.kicked === true
          ? "live session dropped after a policy change"
          : m.reason === "unverified"
            ? "address could not be verified"
            : "not on the allowlist",
      ].join(" · ");
    }

    case "DEVICE_IP_POLICY_UPDATED": {
      const n = (v: unknown) => (Array.isArray(v) ? v.length : 0);
      const ranges = (k: number) => (k ? `${k} range${k === 1 ? "" : "s"}` : "any address");
      if (m.teamDefault === true) {
        const devices = typeof m.devices === "number" ? ` · ${m.devices} inheriting device${m.devices === 1 ? "" : "s"}` : "";
        return `team default: ${ranges(n(m.allowlist))}${devices}${m.confirmedLockout === true ? " · excludes some devices' current address" : ""}`;
      }
      const device = str(m.name) ?? str(m.deviceId) ?? "a device";
      const how = m.inherit === true ? `team default (${ranges(n(m.effective))})` : ranges(n(m.effective));
      return `${device}: ${how}${m.confirmedLockout === true ? " · excludes its current address" : ""}`;
    }

    case "TEAM_CREATED":
    case "TEAM_DELETED":
      return str(m.name) ?? "the team";

    case "TEAM_MEMBER_INVITED":
      return [str(m.email), str(m.role)].filter(Boolean).join(" as ") || "a member";

    case "TEAM_MEMBER_REMOVED":
      return m.self === true ? "left the team" : (str(m.email) ?? "a member");

    case "TEAM_MEMBER_JOINED":
      return str(m.role) ? `as ${str(m.role)}` : "joined";

    case "TEAM_MEMBER_ROLE_CHANGED": {
      const from = str(m.from);
      const to = str(m.to);
      return from && to ? `${from} → ${to}` : (to ?? "role changed");
    }

    case "TEAM_ROLE_CREATED":
    case "TEAM_ROLE_UPDATED":
    case "TEAM_ROLE_DELETED": {
      const name = str(m.name);
      const count = Array.isArray(m.permissions) ? m.permissions.length : null;
      if (name && count !== null) {
        return `${name} · ${count} permission${count === 1 ? "" : "s"}`;
      }
      return name ?? "a role";
    }

    case "ALERT_FIRED": {
      const name = str(m.name);
      const device = str(m.device);
      const value =
        typeof m.value !== "number" || m.metric === "TAMPER"
          ? null
          : m.metric === "COMPLIANCE"
            ? `${m.value} failing check${m.value === 1 ? "" : "s"}`
            : `${m.value}%`;
      // Event alerts (device addresses) carry a sentence instead of a value.
      if (typeof m.detail === "string" && typeof m.metric === "string" && EVENT_ALERT_METRICS.has(m.metric)) {
        return [name, m.detail].filter(Boolean).join(" · ");
      }
      return [name, device, value].filter(Boolean).join(" · ") || "an alert";
    }

    case "ALERT_RULE_CREATED":
    case "ALERT_RULE_UPDATED":
    case "ALERT_RULE_DELETED": {
      const name = str(m.name) ?? "a rule";
      if (typeof m.aiInvestigate === "boolean") return `${name} · AI investigation ${m.aiInvestigate ? "on" : "off"}`;
      if (typeof m.enabled === "boolean") return `${name} · ${m.enabled ? "enabled" : "disabled"}`;
      return name;
    }

    case "AI_INVESTIGATION_RUN":
    case "AI_INVESTIGATION_SKIPPED": {
      const target = [str(m.rule), str(m.device) ? `on ${str(m.device)}` : null].filter(Boolean).join(" ") || "an alert";
      const extra =
        entry.action === "AI_INVESTIGATION_SKIPPED"
          ? str(m.reason)?.replace(/_/g, " ")
          : [str(m.status), typeof m.proposals === "number" && m.proposals > 0 ? `${m.proposals} proposed` : null]
              .filter(Boolean)
              .join(", ");
      return [target, extra].filter(Boolean).join(" · ");
    }

    case "AI_TASK_CREATED":
    case "AI_TASK_UPDATED":
    case "AI_TASK_DELETED":
    case "AI_TASK_RUN": {
      const name = str(m.name) ?? "a task";
      const parts: (string | null)[] = [name];
      if (m.paused === true) parts.push(`paused: ${clip(str(m.reason), 80) ?? "creator lost access"}`);
      else if (typeof m.status === "string") parts.push(m.status.toLowerCase());
      if (m.runRequested === true) parts.push("run requested");
      if (m.edited === true) parts.push("edited");
      if (entry.action === "AI_TASK_CREATED" && str(m.cron)) parts.push(str(m.cron));
      if (entry.action === "AI_TASK_RUN" && typeof m.proposals === "number" && m.proposals > 0) parts.push(`${m.proposals} proposed`);
      return parts.filter(Boolean).join(" · ");
    }

    case "RUNBOOK_PROPOSED":
    case "RUNBOOK_ACCEPTED":
    case "RUNBOOK_REJECTED":
    case "RUNBOOK_UPDATED":
    case "RUNBOOK_DELETED": {
      const title = clip(str(m.title)) ?? "a runbook";
      const parts: (string | null)[] = [title];
      if (typeof m.version === "number") parts.push(`v${m.version}`);
      if (m.created === true || m.new === true) parts.push("new");
      if (m.edited === true) parts.push("with edits");
      return parts.filter(Boolean).join(" · ");
    }

    case "COMPLIANCE_RULE_CREATED":
    case "COMPLIANCE_RULE_UPDATED":
    case "COMPLIANCE_RULE_DELETED": {
      const name = str(m.name) ?? "a rule";
      if (typeof m.enabled === "boolean") {
        return `${name} · ${m.enabled ? "enabled" : "disabled"}`;
      }
      const rule = str(m.rule);
      return rule ? `${name} · ${rule}` : name;
    }

    case "SCHEDULE_CREATED":
    case "SCHEDULE_UPDATED":
    case "SCHEDULE_DELETED":
      return str(m.name) ?? "a schedule";

    case "SCHEDULE_RAN": {
      const name = str(m.name);
      const n = typeof m.devices === "number" ? m.devices : null;
      return name && n !== null
        ? `${name} · ${n} device${n === 1 ? "" : "s"}`
        : (name ?? "a schedule");
    }

    case "AI_MEMORY_CREATED":
      return [memoryNote(m), m.source === "ai" ? "saved by the assistant" : null, m.status === "PROPOSED" ? "awaiting acceptance" : null]
        .filter(Boolean)
        .join(" · ");

    case "AI_MEMORY_UPDATED":
      return [memoryNote(m), m.accepted === true ? "accepted" : "edited"].join(" · ");

    case "AI_MEMORY_DELETED":
      return [memoryNote(m), m.rejected === true ? "rejected" : null].filter(Boolean).join(" · ");

    case "AI_PROPOSAL_RUN": {
      const outcome =
        m.outcome === "held" ? "held for approval" : m.outcome === "dispatched" ? "dispatched" : "refused";
      return [
        clip(str(m.command)) ?? "a command",
        outcome,
        m.channel === "telegram" ? "via Telegram" : null,
        str(m.error) ? clip(str(m.error), 80) : null,
      ]
        .filter(Boolean)
        .join(" · ");
    }

    case "DEVICE_LOGS_QUERIED":
    case "DEVICE_LOGS_FOLLOWED": {
      const units = Array.isArray(m.units) ? m.units.filter((u): u is string => typeof u === "string") : [];
      const source =
        m.source === "file" ? clip(str(m.path), 60) ?? "a file" : m.source === "files" ? "list of log files" : units.length ? units.join(", ") : "journal";
      return [
        str(m.deviceName) ?? entry.targetId ?? "a device",
        source,
        str(m.since) ? `since ${str(m.since)}` : null,
        typeof m.priority === "number" ? `priority ≤ ${m.priority}` : null,
        str(m.filter) ? `filter "${clip(str(m.filter), 40)}"` : null,
        m.via === "ai" ? "by the AI assistant" : null,
      ]
        .filter(Boolean)
        .join(" · ");
    }

    case "AI_SETTINGS_UPDATED": {
      const before = (m.before ?? {}) as Record<string, unknown>;
      const after = (m.after ?? {}) as Record<string, unknown>;
      const show = (v: unknown, unit = "") => (v === null || v === undefined ? "default" : `${v}${unit}`);
      const parts: string[] = [];
      if (before.model !== after.model) parts.push(`model ${show(before.model)} → ${show(after.model)}`);
      if (before.monthlyTokenQuota !== after.monthlyTokenQuota) {
        parts.push(`quota ${show(before.monthlyTokenQuota)} → ${show(after.monthlyTokenQuota)}`);
      }
      if (before.sessionRetentionDays !== after.sessionRetentionDays) {
        parts.push(`retention ${show(before.sessionRetentionDays, "d")} → ${show(after.sessionRetentionDays, "d")}`);
      }
      if ((before.logAccess === true) !== (after.logAccess === true)) {
        parts.push(after.logAccess === true ? "log access turned on" : "log access turned off");
      }
      return parts.join(" · ") || "no change";
    }

    case "TELEGRAM_GATEWAY_CONFIGURED": {
      const bot = str(m.botUsername);
      const replaced = str(m.replaced);
      return [bot ? `@${bot}` : "a bot", replaced && m.sameBot !== true ? `replaced @${replaced}` : replaced ? "new token" : null]
        .filter(Boolean)
        .join(" · ");
    }

    case "TELEGRAM_GATEWAY_REMOVED": {
      const bot = str(m.botUsername);
      const n = typeof m.unlinked === "number" ? m.unlinked : 0;
      return [bot ? `@${bot}` : "a bot", n ? `${n} account${n === 1 ? "" : "s"} unlinked` : null].filter(Boolean).join(" · ");
    }

    case "TELEGRAM_LINKED":
      return str(m.telegramUsername) ? `@${str(m.telegramUsername)}` : `Telegram user ${str(m.telegramUserId) ?? ""}`.trim();

    case "TELEGRAM_UNLINKED": {
      const via: Record<string, string> = {
        dashboard: "from the dashboard",
        telegram: "from Telegram",
        session_revoked: "signed out everywhere",
        left_team: "left the team",
      };
      return [`Telegram user ${str(m.telegramUserId) ?? ""}`.trim(), typeof m.via === "string" ? via[m.via] : null]
        .filter(Boolean)
        .join(" · ");
    }

    case "AI_QUOTA_EXCEEDED":
      return typeof m.used === "number" && typeof m.quota === "number"
        ? `${m.used.toLocaleString("en-US")} of ${m.quota.toLocaleString("en-US")} tokens this month`
        : "monthly quota";

    case "AI_CONSULTED": {
      const prompt = str(m.prompt);
      if (!prompt) return "a question";
      return prompt.length > 70 ? `${prompt.slice(0, 70)}…` : prompt;
    }

    case "SCRIPT_CREATED":
    case "SCRIPT_ARCHIVED":
    case "SCRIPT_RESTORED":
      return str(m.name) ?? "a script";

    case "SCRIPT_UPDATED": {
      const name = str(m.name) ?? "a script";
      const renamed = str(m.previousName) ? ` (was ${str(m.previousName)})` : "";
      const version =
        m.newVersion === true && typeof m.version === "number" ? ` → v${m.version}` : "";
      return `${name}${renamed}${version}`;
    }

    case "TEAM_INVITE_REVOKED":
      return str(m.email) ?? "an invite";

    case "AUDIT_EXPORTED": {
      const format = typeof m.format === "string" ? m.format.toUpperCase() : null;
      const from = str(m.from);
      const to = str(m.to);
      const range = from || to ? `${from ?? "start"} → ${to ?? "now"}` : "all time";
      return [format, range, str(m.action), str(m.actor)].filter(Boolean).join(" · ");
    }

    case "AUDIT_SINK_CREATED":
      return [str(m.name), str(m.host)].filter(Boolean).join(" · ") || "a stream";

    case "AUDIT_SINK_UPDATED":
      return [str(m.name), str(m.change)].filter(Boolean).join(" · ") || "a stream";

    case "AUDIT_SINK_DELETED":
      return str(m.name) ?? "a stream";

    case "MAINTENANCE_WINDOW_CREATED":
    case "MAINTENANCE_WINDOW_UPDATED":
    case "MAINTENANCE_WINDOW_DELETED": {
      const parts: (string | null)[] = [str(m.name) ?? "a window", str(m.timing)];
      if (m.suppressAlerts === true) parts.push("silences alerts");
      if (m.enabled === false) parts.push("disabled");
      if (entry.action === "MAINTENANCE_WINDOW_UPDATED" && str(m.changed)) parts.push(`changed: ${str(m.changed)}`);
      return parts.filter(Boolean).join(" · ");
    }

    case "ALERT_SUPPRESSED":
      return [str(m.name), str(m.device), str(m.window) ? `window ${str(m.window)}` : null].filter(Boolean).join(" · ") || "an alert";

    case "SCHEDULE_RUN_SKIPPED":
      return [str(m.name) ?? "a schedule", str(m.reason)].filter(Boolean).join(" · ");

    case "VULN_IGNORED":
    case "VULN_IGNORE_REMOVED": {
      const scope = str(m.device) ?? "all devices";
      const until = typeof m.expiresAt === "string" ? `until ${m.expiresAt.slice(0, 10)}` : null;
      return [str(m.advisoryId) ?? "an advisory", scope, until, clip(str(m.reason))].filter(Boolean).join(" · ");
    }

    default:
      // Never fall back to a bare cuid: it is noise to a reader.
      return str(m.name) ?? str(m.deviceId) ?? entry.targetType ?? "";
  }
}
