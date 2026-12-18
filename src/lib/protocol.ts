/**
 * Zenstier MQTT wire protocol.
 *
 * This is the contract between the Next.js backend and the Go agent
 * (mirrored in agent/internal/protocol). Any change here MUST be mirrored
 * there.
 *
 * Bump the version only for a change an older peer would misread. Both sides
 * reject any other version outright, so a bump strands every agent not yet
 * upgraded. Adding an optional field or a new command type does not need one:
 * an old agent ignores unknown fields and answers an unknown type with a
 * `rejected` result, which the server records as a failed command.
 */
import { z } from "zod";

export const PROTOCOL_VERSION = 1;

// ── Topics ──────────────────────────────────────────────────────────────────

export const topics = {
  command: (deviceId: string) => `zenstier/${deviceId}/command`,
  result: (deviceId: string) => `zenstier/${deviceId}/result`,
  status: (deviceId: string) => `zenstier/${deviceId}/status`,
  broadcastCommand: (groupId: string) =>
    `zenstier/broadcast/${groupId}/command`,
  /** Terminal keystrokes, server → agent. */
  ptyIn: (deviceId: string, sessionId: string) =>
    `zenstier/${deviceId}/pty/${sessionId}/in`,
  // Wildcards used by the backend worker.
  allResults: "zenstier/+/result",
  allStatus: "zenstier/+/status",
  allPtyOut: "zenstier/+/pty/+/out",
} as const;

/** Splits `zenstier/{deviceId}/pty/{sessionId}/out`. */
export function ptyTopic(topic: string): { deviceId: string; sessionId: string } | null {
  const parts = topic.split("/");
  if (parts.length !== 5 || parts[0] !== "zenstier" || parts[2] !== "pty" || parts[4] !== "out") {
    return null;
  }
  return parts[1] && parts[3] ? { deviceId: parts[1], sessionId: parts[3] } : null;
}

/** Extracts the device id from `zenstier/{deviceId}/(result|status)`. */
export function deviceIdFromTopic(topic: string): string | null {
  const parts = topic.split("/");
  if (parts.length !== 3 || parts[0] !== "zenstier") return null;
  if (parts[1] === "broadcast") return null;
  return parts[1] || null;
}

// ── Command (backend → agent) ───────────────────────────────────────────────

export const commandTypeSchema = z.enum([
  "exec",
  "cancel",
  "ping",
  "collect_facts",
  /** Pushes a new broadcast-group membership list to the agent. */
  "update_groups",
  /** Download a staged file from the dashboard and write it on the host. */
  "file_get",
  /** Upload a file from the host to the dashboard. */
  "file_put",
  /** Install a signed agent release and restart. */
  "update_agent",
  /** Start an interactive terminal; I/O then uses the pty topics. */
  "pty_open",
  /** Stage a new broker password. See "Credential rotation" below. */
  "rotate_credential",
  /** Deliver a TLS pin set. See "TLS pins and integrity" below. */
  "update_pins",
  /** Read-only log reads. See "Remote logs" below. */
  "log_query",
  "log_follow",
  /**
   * Deliver the command-signing key certificate. See "Signed commands"
   * below and src/lib/command-signing.ts.
   */
  "update_command_key",
]);

/**
 * update_groups is control-plane and has no history row; its id carries this
 * prefix so the worker can recognise the result instead of reporting it as a
 * result for an unknown command.
 */
export const GROUPS_ID_PREFIX = "groups-";

export const ptyOpenSchema = z.object({
  session_id: z.string().regex(/^[A-Za-z0-9-]{8,64}$/),
  cols: z.number().int().min(1).max(1000),
  rows: z.number().int().min(1).max(1000),
  idle_sec: z.number().int().positive().optional(),
  max_sec: z.number().int().positive().optional(),
});

/** One message on a terminal session topic. See agent/internal/protocol. */
export const ptyFrameSchema = z.discriminatedUnion("t", [
  z.object({ t: z.literal("o"), seq: z.number().int().positive(), d: z.string().max(64 * 1024) }),
  z.object({ t: z.literal("x"), code: z.number().int().optional(), reason: z.string().max(200).optional() }),
]);
export type PtyFrame = z.infer<typeof ptyFrameSchema>;

/**
 * A signed agent release. The agent verifies `signature` against the key
 * compiled into it, so this payload grants nothing on its own.
 */
export const agentUpdateSpecSchema = z.object({
  version: z.string().min(1),
  arch: z.string().min(1),
  url: z.string().min(1),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  signature: z.string().min(1),
});

/**
 * The HTTP leg of a file transfer. `token` is single-use and short-lived; it
 * authorises only this transfer's URL.
 */
export const transferSpecSchema = z.object({
  id: z.string().min(1),
  url: z.string().min(1),
  token: z.string().min(1),
  path: z.string().min(1),
  /** file_get: expected size and digest of the staged file. */
  size: z.number().int().nonnegative().optional(),
  sha256: z.string().optional(),
  /** file_get: permission bits for the written file. */
  mode: z.number().int().min(0).max(0o7777).optional(),
  /** file_put: refuse files larger than this. */
  max_bytes: z.number().int().positive().optional(),
});

export type TransferSpec = z.infer<typeof transferSpecSchema>;

export const commandPayloadSchema = z.object({
  v: z.literal(PROTOCOL_VERSION),
  id: z.string().min(1),
  type: commandTypeSchema.default("exec"),
  issued_at: z.string(),
  expires_at: z.string(),
  issued_by: z.string().optional(),
  command: z.string().default(""),
  shell: z.string().optional(),
  work_dir: z.string().optional(),
  env: z.record(z.string(), z.string()).optional(),
  run_as: z.string().optional(),
  timeout_sec: z.number().int().positive().optional(),
  stream: z.boolean().default(false),
  max_output_bytes: z.number().int().positive().optional(),
  /** Present only for type = "cancel". */
  target_id: z.string().optional(),
  /** Present only for type = "update_groups". */
  groups: z.array(z.string()).optional(),
  /** Present only for type = "file_get" | "file_put". */
  transfer: transferSpecSchema.optional(),
  /** Present only for type = "update_agent". */
  update: agentUpdateSpecSchema.optional(),
  /** Present only for type = "pty_open". */
  pty: ptyOpenSchema.optional(),
  /** Present only for type = "rotate_credential". Never log this payload. */
  credential: z.lazy(() => credentialRotationSchema).optional(),
  /** Present only for type = "update_pins". */
  tls_pins: z.lazy(() => pinUpdateSchema).optional(),
  /** Present only for type = "log_query" | "log_follow". */
  logs: z.lazy(() => logRequestSchema).optional(),
  /** Present only for type = "update_command_key". */
  command_key: z.object({ cert: z.string().max(4096), signature: z.string().max(128) }).optional(),
});

export type CommandPayload = z.infer<typeof commandPayloadSchema>;

// ── Result (agent → backend) ────────────────────────────────────────────────

export const resultKindSchema = z.enum(["accepted", "chunk", "result"]);

export const resultStatusSchema = z.enum([
  "queued",
  "running",
  "completed",
  "failed",
  "timeout",
  "canceled",
  "rejected",
]);

export const resultErrorCodeSchema = z.enum([
  "agent_busy",
  "invalid_command",
  "expired",
  "unsupported_type",
  "spawn_failed",
  "run_as_failed",
  "timeout",
  "internal",
  "transfer_failed",
  "update_refused",
  /** rotate_credential: the agent could not persist the new password. */
  "credential_failed",
  /** update_pins: the pin set was malformed or could not be saved. */
  "pins_invalid",
  /** log_query / log_follow: no journald, or no such file, on this host. */
  "logs_unavailable",
  /**
   * The agent refused a command that was unsigned, signed by a key it does
   * not hold, signed for another device or group, or retained.
   */
  "signature_invalid",
  /** The host's local allow list (agent config `allow:`) refuses this type. */
  "not_allowed",
  /** update_command_key: the certificate did not verify or was older. */
  "command_key_invalid",
]);

/**
 * Host inventory returned by `collect_facts`. Every section is best-effort and
 * bounded: the agent trims it to fit the broker's message size limit and says
 * so in `truncated`.
 */
export const factsSchema = z.object({
  package_manager: z.string().max(32).optional(),
  packages_total: z.number().int().nonnegative().default(0),
  packages: z
    .array(
      z.object({
        name: z.string().max(256),
        version: z.string().max(256),
        /**
         * What distribution advisories are keyed on: the Debian/Ubuntu source
         * package, source RPM name or Alpine origin, and the source (or
         * epoch-qualified) version. Omitted when equal to name / version, and
         * by agents that predate them.
         */
        source: z.string().max(256).optional(),
        source_version: z.string().max(256).optional(),
      }),
    )
    .max(20_000)
    .default([]),
  updates: z
    .array(
      z.object({
        name: z.string().max(256),
        current: z.string().max(256).optional(),
        available: z.string().max(256).optional(),
        security: z.boolean().optional(),
      }),
    )
    .max(20_000)
    .default([]),
  services: z
    .array(
      z.object({
        name: z.string().max(256),
        active: z.string().max(64),
        sub: z.string().max(64),
        description: z.string().max(512).optional(),
      }),
    )
    .max(5_000)
    .default([]),
  listeners: z
    .array(
      z.object({
        proto: z.string().max(16),
        address: z.string().max(64),
        port: z.number().int().min(0).max(65535),
        process: z.string().max(128).optional(),
      }),
    )
    .max(5_000)
    .default([]),
  /** Omitted when the host gives no reliable signal either way. */
  reboot_required: z.boolean().optional(),
  /**
   * ufw and fail2ban; absent from agents that predate them. A malformed
   * section is dropped rather than costing the whole inventory.
   */
  firewall: z.lazy(() => firewallFactsSchema).optional().catch(undefined),
  fail2ban: z.lazy(() => fail2banFactsSchema).optional().catch(undefined),
  integrity: z.lazy(() => integritySchema).optional().catch(undefined),
  /** Accounts, sudo, SSH keys and sshd settings; see hostAccessFactsSchema. */
  host_access: z.lazy(() => hostAccessFactsSchema).optional().catch(undefined),
  truncated: z.boolean().optional(),
  errors: z.record(z.string(), z.string().max(1024)).optional(),
  collected_at: z.string().optional(),
});

export type Facts = z.infer<typeof factsSchema>;

/**
 * Firewall facts (agent internal/facts/firewall.go). Device-reported, so
 * bounded here and re-validated by src/lib/firewall.ts before any value is
 * used to build a change.
 */
export const firewallFactsSchema = z.object({
  ufw_installed: z.boolean().default(false),
  status: z.enum(["active", "inactive", "unknown"]).optional(),
  default_incoming: z.string().max(16).optional(),
  default_outgoing: z.string().max(16).optional(),
  default_routed: z.string().max(16).optional(),
  logging: z.string().max(16).optional(),
  rules: z
    .array(
      z.object({
        number: z.number().int().nonnegative(),
        action: z.string().max(16),
        direction: z.string().max(8),
        log: z.string().max(16).optional(),
        proto: z.string().max(16),
        port: z.string().max(128).optional(),
        from_port: z.string().max(128).optional(),
        app: z.string().max(128).optional(),
        from_app: z.string().max(128).optional(),
        from: z.string().max(64),
        to: z.string().max(64),
        interface: z.string().max(32).optional(),
        interface_out: z.string().max(32).optional(),
        v6: z.boolean().optional(),
        comment: z.string().max(512).optional(),
      }),
    )
    .max(1_000)
    .default([]),
  rules_truncated: z.boolean().optional(),
  other_firewall: z.string().max(32).optional(),
  other_detail: z.string().max(256).optional(),
  pending_rollbacks: z
    .array(z.object({ id: z.string().max(32), due_at: z.string().max(64), what: z.string().max(256).optional() }))
    .max(20)
    .default([]),
  error: z.string().max(1024).optional(),
});
export type FirewallFacts = z.infer<typeof firewallFactsSchema>;

export const fail2banFactsSchema = z.object({
  installed: z.boolean().default(false),
  running: z.boolean().default(false),
  version: z.string().max(32).optional(),
  jails: z
    .array(
      z.object({
        name: z.string().max(64),
        maxretry: z.number().int().default(0),
        findtime: z.number().int().default(0),
        bantime: z.number().int().default(0),
        ignoreip: z.array(z.string().max(64)).max(200).default([]),
        currently_failed: z.number().int().nonnegative().default(0),
        total_failed: z.number().int().nonnegative().default(0),
        currently_banned: z.number().int().nonnegative().default(0),
        total_banned: z.number().int().nonnegative().default(0),
        banned: z.array(z.string().max(64)).max(1_000).default([]),
        banned_truncated: z.boolean().optional(),
      }),
    )
    .max(200)
    .default([]),
  total_banned: z.number().int().nonnegative().default(0),
  available_jails: z.array(z.string().max(64)).max(500).default([]),
  managed: z
    .object({
      sha256: z.string().max(64),
      ignoreip: z.array(z.string().max(64)).max(200).default([]),
      jails: z
        .array(
          z.object({
            name: z.string().max(128),
            enabled: z.boolean().default(false),
            maxretry: z.number().int().optional(),
            findtime: z.number().int().optional(),
            bantime: z.number().int().optional(),
          }),
        )
        .max(100)
        .default([]),
    })
    .optional(),
  error: z.string().max(1024).optional(),
});
export type Fail2banFacts = z.infer<typeof fail2banFactsSchema>;

/**
 * Host access facts (agent internal/facts/hostaccess.go): local accounts,
 * privileged groups, SSH authorized keys, sudo rules and sshd settings.
 * Device-reported and partly user-writable (a user edits their own
 * authorized_keys), so bounded here and re-validated by src/lib/host-access.ts
 * before any value is used to build a change.
 */
export const hostAccessFactsSchema = z.object({
  users: z
    .array(
      z.object({
        name: z.string().max(64),
        uid: z.number().int(),
        gid: z.number().int(),
        home: z.string().max(256).optional(),
        shell: z.string().max(256).optional(),
        login: z.boolean().default(false),
        password: z.enum(["set", "empty", "locked", "none"]).optional().catch(undefined),
        expired: z.boolean().optional(),
        groups: z.array(z.string().max(64)).max(100).default([]),
        keys_error: z.string().max(1024).optional(),
      }),
    )
    .max(2_000)
    .default([]),
  users_total: z.number().int().nonnegative().default(0),
  users_truncated: z.boolean().optional(),
  shadow_readable: z.boolean().default(false),
  groups: z
    .array(
      z.object({
        name: z.string().max(64),
        gid: z.number().int(),
        members: z.array(z.string().max(64)).max(500).default([]),
      }),
    )
    .max(200)
    .default([]),
  keys: z
    .array(
      z.object({
        user: z.string().max(64),
        file: z.string().max(512),
        line: z.number().int().nonnegative(),
        type: z.string().max(64),
        fingerprint: z.string().max(80),
        blob: z.string().max(16_384),
        comment: z.string().max(256).optional(),
        options: z.array(z.string().max(256)).max(20).default([]),
      }),
    )
    .max(1_000)
    .default([]),
  keys_truncated: z.boolean().optional(),
  sudo: z
    .object({
      files: z.array(z.string().max(512)).max(64).default([]),
      rules: z
        .array(
          z.object({
            file: z.string().max(512),
            line: z.number().int().nonnegative(),
            kind: z.enum(["spec", "alias", "defaults"]).catch("spec"),
            text: z.string().max(512),
          }),
        )
        .max(300)
        .default([]),
      rules_truncated: z.boolean().optional(),
      principals: z
        .array(
          z.object({
            kind: z.enum(["user", "group", "uid", "netgroup", "nonunix_group", "all"]),
            name: z.string().max(64),
            all_commands: z.boolean().optional(),
            nopasswd: z.boolean().optional(),
          }),
        )
        .max(500)
        .default([]),
    })
    .optional(),
  sshd: z
    .object({
      installed: z.boolean().default(false),
      source: z.string().max(16).optional(),
      permit_root_login: z.string().max(32).optional(),
      password_authentication: z.string().max(16).optional(),
      pubkey_authentication: z.string().max(16).optional(),
      kbd_interactive_authentication: z.string().max(16).optional(),
      permit_empty_passwords: z.string().max(16).optional(),
      authorized_keys_file: z.array(z.string().max(256)).max(16).optional(),
      authorized_keys_command: z.string().max(256).optional(),
      ports: z.array(z.number().int().min(1).max(65535)).max(16).default([]),
      allow_users: z.array(z.string().max(256)).max(64).default([]),
      allow_groups: z.array(z.string().max(256)).max(64).default([]),
      deny_users: z.array(z.string().max(256)).max(64).default([]),
      deny_groups: z.array(z.string().max(256)).max(64).default([]),
      error: z.string().max(1024).optional(),
    })
    .optional(),
  errors: z.record(z.string(), z.string().max(2048)).optional(),
});
export type HostAccessFacts = z.infer<typeof hostAccessFactsSchema>;

export const resultPayloadSchema = z.object({
  v: z.literal(PROTOCOL_VERSION),
  id: z.string().min(1),
  device_id: z.string().min(1),
  kind: resultKindSchema,
  status: resultStatusSchema.optional(),

  exit_code: z.number().int().nullable().optional(),
  stdout: z.string().optional(),
  stderr: z.string().optional(),
  truncated: z.boolean().optional(),
  dropped_bytes: z.number().int().nonnegative().optional(),

  started_at: z.string().nullable().optional(),
  finished_at: z.string().nullable().optional(),
  duration_ms: z.number().int().nonnegative().nullable().optional(),

  agent_version: z.string().optional(),
  error_code: resultErrorCodeSchema.nullable().optional(),
  error: z.string().nullable().optional(),

  // chunk-only fields
  seq: z.number().int().nonnegative().optional(),
  stream: z.enum(["stdout", "stderr"]).optional(),
  data: z.string().optional(),
  eof: z.boolean().optional(),

  // collect_facts only
  facts: factsSchema.optional(),

  // file_get / file_put only: what the agent actually wrote or sent. The
  // digest arrives over the broker's TLS, so it vouches for the HTTP leg.
  sha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  bytes: z.number().int().nonnegative().optional(),

  // log_query only. A malformed answer is dropped, not the whole result, so
  // the waiting request still hears back.
  logs: z.lazy(() => logResultSchema).optional().catch(undefined),
});

export type ResultPayload = z.infer<typeof resultPayloadSchema>;

// ── Status (agent → backend, retained) ──────────────────────────────────────

export const osInfoSchema = z.object({
  distro: z.string().optional(),
  version: z.string().optional(),
  kernel: z.string().optional(),
  arch: z.string().optional(),
  pretty: z.string().optional(),
  hostname: z.string().optional(),
});

export type OsInfo = z.infer<typeof osInfoSchema>;

export const metricsSchema = z.object({
  cpu_percent: z.number().default(0),
  mem_total_kb: z.number().default(0),
  mem_used_kb: z.number().default(0),
  mem_percent: z.number().default(0),
  disk_total_kb: z.number().default(0),
  disk_used_kb: z.number().default(0),
  disk_percent: z.number().default(0),
  load1: z.number().default(0),
  load5: z.number().default(0),
  load15: z.number().default(0),
  uptime_sec: z.number().default(0),
  processes: z.number().default(0),
});

export type Metrics = z.infer<typeof metricsSchema>;

/**
 * An automatic rollback of a failed agent self-update, reported by the
 * restored agent on its on-connect `online` status until the broker acked
 * one. `from_version` is running again; `to_version` is the release that
 * failed. Re-delivered with the retained status, so keyed on (device, at).
 */
export const updateRollbackSchema = z.object({
  from_version: z.string().min(1).max(64),
  to_version: z.string().min(1).max(64),
  /** unconfirmed | crash_loop | service_failed; unknown codes are kept. */
  code: z.string().max(32).optional(),
  reason: z.string().max(500).default(""),
  at: z.string().max(64),
});

export type UpdateRollback = z.infer<typeof updateRollbackSchema>;

export const statusPayloadSchema = z.object({
  v: z.literal(PROTOCOL_VERSION),
  state: z.enum(["online", "offline"]),
  device_id: z.string().min(1),
  agent_version: z.string().optional(),
  /** New per connection attempt; fences stale Last-Will messages. */
  session_id: z.string().optional(),
  boot_id: z.string().optional(),
  reason: z.string().optional(),
  started_at: z.string().optional(),
  ts: z.string().optional(),
  os: osInfoSchema.optional(),
  metrics: metricsSchema.optional(),
  /** A malformed report is dropped rather than costing the status. */
  rollback: updateRollbackSchema.optional().catch(undefined),
  /** Rotation id of the password this connection used (on-connect only). */
  credential_id: z.string().max(64).optional(),
  /** On-connect only; see "TLS pins and integrity". */
  integrity: z.lazy(() => integritySchema).optional().catch(undefined),
  /** On-connect only: e.g. "signed_commands", "allow_list". */
  capabilities: z.array(z.string().max(64)).max(32).optional().catch(undefined),
  /** On-connect and heartbeats; see "Signed commands". */
  command_key: z.lazy(() => commandKeyReportSchema).optional().catch(undefined),
});

export type StatusPayload = z.infer<typeof statusPayloadSchema>;

// ── Credential rotation ─────────────────────────────────────────────────────
//
// rotate_credential delivers a new broker password over the device's own
// command topic. The agent persists it as pending beside the current one and
// answers `completed`; only then does the server set it at the broker, which
// drops the session. The agent falls back to the old password until the new
// one has worked once, and reports the rotation id as `credential_id` in the
// on-connect status. An agent that predates the type answers `rejected`, and
// the broker is left alone. See src/server/modules/devices/credential-rotation.ts.

/** System command with no history row; the id is the rotation id. */
export const CREDENTIAL_ID_PREFIX = "cred-";

export const credentialRotationSchema = z.object({
  password: z.string().min(32).max(256),
});

// ── TLS pins and integrity ──────────────────────────────────────────────────
//
// update_pins delivers an SPKI pin set (base64 SHA-256 of the DER
// SubjectPublicKeyInfo) for the broker and the dashboard. The agent keeps it
// pending beside the set it enforces until a connection presents a key in it,
// so a wrong set never cuts a device off (agent/internal/pins). The agent
// reports both in `integrity.tls_pins`; the worker re-sends the configured set
// on every connect until the agent holds it.
//
// `integrity` rides the on-connect status and facts: hashes of the running
// binary, unit files and a normalised security-relevant view of the config.
// A root attacker can forge it; it detects drift and careless tampering. See
// src/server/modules/devices/integrity.service.ts.

/** System command with no history row. */
export const PINS_ID_PREFIX = "pins-";

const pinSchema = z.string().regex(/^[A-Za-z0-9+/]{43}=$/);
const pinListSchema = z.array(pinSchema).max(16);

export const pinUpdateSchema = z.object({
  id: z.string().min(1).max(64),
  broker: pinListSchema,
  server: pinListSchema,
});
export type PinUpdate = z.infer<typeof pinUpdateSchema>;

const endpointPinsSchema = z.object({
  id: z.string().max(64).optional(),
  pins: z.array(z.string().max(64)).max(16).default([]),
  pending: z
    .array(z.object({ id: z.string().max(64), pins: z.array(z.string().max(64)).max(16).default([]) }))
    .max(5)
    .default([]),
});
export type EndpointPinsReport = z.infer<typeof endpointPinsSchema>;

const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/);

export const integritySchema = z.object({
  version: z.string().max(64).optional(),
  arch: z.string().max(32).optional(),
  binary_sha256: sha256Hex.optional(),
  binary_path: z.string().max(512).optional(),
  units: z
    .array(z.object({ path: z.string().max(512), sha256: sha256Hex }))
    .max(50)
    .default([]),
  config_sha256: sha256Hex.optional(),
  config_path: z.string().max(512).optional(),
  config_mode: z.string().regex(/^[0-7]{3,4}$/).optional(),
  config_uid: z.number().int().nonnegative().optional(),
  config_gid: z.number().int().nonnegative().optional(),
  tls_pins: z.object({ broker: endpointPinsSchema, server: endpointPinsSchema }).optional(),
  /** The command-signing key in force (rewritten by the agent itself). */
  command_key: z.lazy(() => commandKeyReportSchema).optional().catch(undefined),
  /** The host's local allow list, which the server cannot change. */
  allow: z.lazy(() => allowReportSchema).optional().catch(undefined),
  errors: z.record(z.string(), z.string().max(1024)).optional(),
});
export type IntegrityReport = z.infer<typeof integritySchema>;

// ── Remote logs ─────────────────────────────────────────────────────────────
//
// Read-only access to the systemd journal and to regular files under
// /var/log (agent internal/logs). Nothing is executable: the agent builds a
// fixed journalctl argv from these validated fields, never a shell, and
// confines file paths itself. Every rule here is applied again by the agent.
//
// log_query is one-shot. Its id carries LOGS_ID_PREFIX and has no history
// row: the worker relays the result to the waiting request over Redis and
// never stores it (src/server/modules/logs). log_follow starts a live tail
// whose frames use the session topics below, like a terminal; the server
// sends a keepalive every 30s and the agent ends a follow without one.

/** log_query / log_follow command ids; no history row, never stored. */
export const LOGS_ID_PREFIX = "logs-";

export const logTopics = {
  /** Server → agent: {"t":"k"} keepalive, {"t":"c"} close. */
  in: (deviceId: string, sessionId: string) => `zenstier/${deviceId}/logs/${sessionId}/in`,
  /** Worker wildcard for every device's follow frames. */
  allOut: "zenstier/+/logs/+/out",
} as const;

/** Splits `zenstier/{deviceId}/logs/{sessionId}/out`. */
export function logsTopic(topic: string): { deviceId: string; sessionId: string } | null {
  const parts = topic.split("/");
  if (parts.length !== 5 || parts[0] !== "zenstier" || parts[2] !== "logs" || parts[4] !== "out") {
    return null;
  }
  return parts[1] && parts[3] ? { deviceId: parts[1], sessionId: parts[3] } : null;
}

/** Limits shared with agent/internal/logs; keep in step. */
export const LOG_LIMITS = {
  maxUnits: 8,
  maxLines: 2000,
  defaultLines: 200,
  maxFollowBacklog: 200,
  maxFilterLength: 256,
  maxPathLength: 512,
  maxMessageBytes: 8 * 1024,
  maxRelativeDays: 366,
} as const;

/** systemd unit names: no leading dash (never an option), spaces or globs. */
export const LOG_UNIT_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9:_.@-]{0,127}$/;
/** "15m", "2h", "7d": that long ago. */
export const LOG_RELATIVE_PATTERN = /^([0-9]{1,6})([smhd])$/;
export const LOG_SESSION_PATTERN = /^[A-Za-z0-9-]{8,64}$/;

const RELATIVE_SECONDS = { s: 1, m: 60, h: 3600, d: 86_400 } as const;

/** Seconds ago for a relative time, or null if it is not one. */
export function relativeSeconds(value: string): number | null {
  const m = LOG_RELATIVE_PATTERN.exec(value);
  if (!m) return null;
  return Number(m[1]) * RELATIVE_SECONDS[m[2] as keyof typeof RELATIVE_SECONDS];
}

const logTimeSchema = z
  .string()
  .max(40)
  .refine((v) => {
    const rel = relativeSeconds(v);
    if (rel !== null) return rel > 0 && rel <= LOG_LIMITS.maxRelativeDays * 86_400;
    return z.iso.datetime({ offset: true }).safeParse(v).success;
  }, "Use a relative age like 15m, 2h or 7d, or an RFC 3339 time");

/** Absolute time of a validated since/until value, for ordering checks. */
export function logTimeToDate(value: string, now = Date.now()): Date {
  const rel = relativeSeconds(value);
  return rel !== null ? new Date(now - rel * 1000) : new Date(value);
}

const JOURNAL_ONLY = ["units", "priority", "kernel", "boot", "since", "until"] as const;

/**
 * One log_query / log_follow request, as sent to the agent. Callers build it
 * from user or model input and must parse it with this schema first.
 */
export const logRequestSchema = z
  .object({
    source: z.enum(["journal", "file", "files"]),
    units: z.array(z.string().regex(LOG_UNIT_PATTERN, "Invalid unit name")).max(LOG_LIMITS.maxUnits).optional(),
    since: logTimeSchema.optional(),
    until: logTimeSchema.optional(),
    priority: z.number().int().min(0).max(7).optional(),
    kernel: z.boolean().optional(),
    boot: z.enum(["current", "previous"]).optional(),
    filter: z
      .string()
      .max(LOG_LIMITS.maxFilterLength)
      .refine((v) => !/[\x00-\x1f\x7f]/.test(v), "The filter cannot contain control characters")
      .optional(),
    regex: z.boolean().optional(),
    case_sensitive: z.boolean().optional(),
    path: z
      .string()
      .max(LOG_LIMITS.maxPathLength)
      .refine(
        (p) => p.startsWith("/var/log/") && !p.includes("\0") && !p.split("/").some((s, i) => i > 0 && (s === "" || s === "." || s === "..")),
        "Only files under /var/log can be read (an absolute, clean path)",
      )
      .optional(),
    lines: z.number().int().min(0).max(LOG_LIMITS.maxLines).optional(),
    session_id: z.string().regex(LOG_SESSION_PATTERN).optional(),
    idle_sec: z.number().int().positive().max(600).optional(),
    max_sec: z.number().int().positive().max(3600).optional(),
  })
  .superRefine((r, ctx) => {
    const issue = (message: string, path: string) => ctx.addIssue({ code: "custom", message, path: [path] });
    const follow = r.session_id !== undefined;
    if (r.source === "files") {
      for (const k of [...JOURNAL_ONLY, "filter", "path"] as const) {
        if (r[k] !== undefined && r[k] !== false) issue("The file list takes no other fields", k);
      }
      if (follow) issue("The file list cannot be followed", "session_id");
      return;
    }
    if (r.source === "file") {
      if (!r.path) issue("Choose a file under /var/log", "path");
      for (const k of JOURNAL_ONLY) {
        if (r[k] !== undefined && r[k] !== false) issue("Applies to the journal only", k);
      }
    } else if (r.path !== undefined) {
      issue("A path applies to the file source only", "path");
    }
    if (follow) {
      if (r.since !== undefined || r.until !== undefined) issue("A live view starts now; since and until do not apply", "since");
      if (r.boot === "previous") issue("The previous boot cannot be followed", "boot");
      if ((r.lines ?? 0) > LOG_LIMITS.maxFollowBacklog) issue(`At most ${LOG_LIMITS.maxFollowBacklog} lines of backlog`, "lines");
    } else if (r.lines === 0) {
      issue("Ask for at least one line", "lines");
    }
    if (r.since && r.until) {
      const now = Date.now();
      if (logTimeToDate(r.since, now) >= logTimeToDate(r.until, now)) issue("Since must be before until", "until");
    }
  });
export type LogRequest = z.infer<typeof logRequestSchema>;

export const logEntrySchema = z.object({
  t: z.string().max(40).optional(),
  p: z.number().int().min(0).max(7).optional(),
  u: z.string().max(256).optional(),
  i: z.string().max(256).optional(),
  pid: z.string().max(10).optional(),
  // Clipped by the agent to 8 KiB plus a marker; a little slack for UTF-16.
  m: z.string().max(LOG_LIMITS.maxMessageBytes + 64),
});
export type LogEntry = z.infer<typeof logEntrySchema>;

export const logResultSchema = z.object({
  source: z.enum(["journal", "file", "files"]),
  entries: z.array(logEntrySchema).max(LOG_LIMITS.maxLines).default([]),
  files: z
    .array(z.object({ path: z.string().max(1024), size: z.number().int().nonnegative(), modified: z.string().max(64) }))
    .max(500)
    .default([]),
  truncated: z.boolean().optional(),
  scan_limited: z.boolean().optional(),
  scanned: z.number().int().nonnegative().default(0),
  notice: z.string().max(4096).optional(),
});
export type LogResult = z.infer<typeof logResultSchema>;

/** One message on a follow session's out topic. */
export const logFrameSchema = z.discriminatedUnion("t", [
  z.object({
    t: z.literal("l"),
    seq: z.number().int().positive(),
    e: z.array(logEntrySchema).max(1000).default([]),
    dropped: z.number().int().nonnegative().optional(),
  }),
  z.object({ t: z.literal("x"), reason: z.string().max(500).optional() }),
]);
export type LogFrame = z.infer<typeof logFrameSchema>;

// ── Browser-facing SSE events ───────────────────────────────────────────────

export type SseEvent =
  | {
      type: "command.accepted";
      commandId: string;
      deviceId: string;
      /** "queued" while waiting for a worker slot, then "running". */
      status: "queued" | "running";
    }
  | {
      type: "command.chunk";
      commandId: string;
      deviceId: string;
      stream: "stdout" | "stderr";
      seq: number;
      data: string;
    }
  | {
      type: "command.result";
      commandId: string;
      deviceId: string;
      status: string;
      exitCode: number | null;
      stdout: string;
      stderr: string;
      truncated: boolean;
      durationMs: number | null;
      error: string | null;
    }
  | {
      type: "device.status";
      deviceId: string;
      status: "ONLINE" | "OFFLINE";
      lastSeenAt: string | null;
    }
  | {
      type: "device.metrics";
      deviceId: string;
      cpuPercent: number;
      memPercent: number;
      diskPercent: number;
      load1: number;
      uptimeSec: number;
      processes: number;
      recordedAt: string;
    }
  | {
      type: "device.facts";
      deviceId: string;
      collectedAt: string;
      pendingUpdates: number;
      securityUpdates: number;
      /** Null when unknown. */
      rebootRequired: boolean | null;
    }
  | {
      type: "transfer.updated";
      deviceId: string;
      transferId: string;
      status: string;
    }
  | { type: "terminal.output"; sessionId: string; seq: number; data: string }
  | { type: "terminal.exit"; sessionId: string; code: number | null; reason: string }
  | {
      /** An approval request was created or decided. Sent on the team channel. */
      type: "approval.updated";
      requestId: string;
      status: "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED" | "CANCELLED" | "FAILED";
      /** Set once approved: the dispatched commands, so a console can follow them. */
      batchId: string | null;
      dispatched: { deviceId: string; commandId: string }[];
      error: string | null;
    }
  | { type: "ping"; ts: string };

// ── Signed commands and the local allow list ────────────────────────────────
//
// Every message on a command topic, and every terminal or log-follow input
// frame, is signed with the dashboard's command-signing key; an agent that
// announces "signed_commands" refuses anything else (agent internal/cmdsig,
// wire format in src/lib/command-signing.ts). The agent learns the key from
// a certificate signed by the release key, sent at enrollment and as
// update_command_key whenever its reported key id differs from the server's.
//
// The allow list is local configuration on the host: whole classes of
// command (exec, pty, file_transfer, update, logs) switched off. Refusals
// come back as `not_allowed`. The server only displays it.

export const AGENT_CAPABILITY_SIGNED_COMMANDS = "signed_commands";
export const AGENT_CAPABILITY_ALLOW_LIST = "allow_list";

export const commandKeyReportSchema = z.object({
  key_id: z.string().max(64).optional(),
  serial: z.number().int().nonnegative().optional(),
});
export type CommandKeyReport = z.infer<typeof commandKeyReportSchema>;

export const allowReportSchema = z.object({
  exec: z.boolean(),
  pty: z.boolean(),
  file_transfer: z.boolean(),
  update: z.boolean(),
  logs: z.boolean(),
});
export type AllowReport = z.infer<typeof allowReportSchema>;
