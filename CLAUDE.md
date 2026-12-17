# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

@AGENTS.md

Zenstier is a remote command execution platform: a Next.js 16 dashboard, a separate Node MQTT ingest worker, a Mosquitto broker, and a Go agent on each managed Linux host. README.md has the full design rationale and INSTALL.md covers deployment. Read them before changing security-sensitive behaviour.

## Commands

Package manager is **pnpm**. Infra (Postgres :5480, Redis :6385, Mosquitto :8883) runs in Docker.

```bash
./scripts/bootstrap.sh       # idempotent: .env with secrets, certs, containers, migrations, broker roles
pnpm infra:up / infra:down   # docker compose
pnpm dev                     # next dev on :3020 + worker (tsx watch), via concurrently
pnpm dev:web                 # dashboard only (no live updates without the worker)
pnpm worker:dev              # worker only
pnpm build && pnpm start:all # production: next start + worker
pnpm lint                    # eslint (flat config, next core-web-vitals + typescript)
pnpm exec tsc --noEmit       # typecheck (no script defined)

pnpm db:migrate              # prisma migrate dev (config in prisma7.config.ts)
pnpm db:generate             # client is generated to src/generated/prisma (gitignored)
pnpm user:create             # create an account (public sign-up is closed by default)

pnpm agent:build             # Go agent, cross-compiled in a golang container -> agent/dist/
pnpm agent:release keygen|sign  # ed25519 release signing for agent self-update (see INSTALL.md)
make -C agent test           # Go tests (also vet, tidy, fmt, fmt-check), all run in Docker; no host Go needed
```

**Tests.** There is no JS test runner. Verification is done by scripts that run against the live stack (infra up, `.env` present):

```bash
pnpm dynsec:verify     # broker ACL isolation + live revocation
pnpm rbac:verify       # privilege escalation + team isolation
pnpm ssrf:verify       # webhook URL guard
pnpm approvals:verify  # four-eyes gate, self-approval, expiry, role allowlists
pnpm access:verify     # IP allow/blocklists, token AND team lists, lockout, spoofed XFF
pnpm access:reset <team-slug>   # break-glass: clear a team's IP lists
pnpm rotation:verify   # credential rotation: lock-out safety, old agents, no-ack, bystanders
pnpm deviceip:verify   # device source-address policy: broker refusal/kick, exempt backends, HTTP, alerts, sync
pnpm ai:verify         # AI agent vs a local stub provider: tool scoping/permissions, no execution path, memory, quota, sessions
pnpm ai-automation:verify  # alert investigations, scheduled AI tasks, runbook review/versioning vs the stub provider
pnpm maintenance:verify    # (stop the worker first) maintenance windows: alert suppression + post-window firing, schedule/rollout gating, scoping, isolation
node --experimental-strip-types src/lib/maintenance.test.mjs   # window timing: recurring across midnight, overlaps, until, UTC
pnpm dynsec:reconcile  # broker/DB drift (--fix removes orphaned credentials)
node --experimental-strip-types src/server/modules/auth/totp.test.mjs   # RFC 6238 vectors
node --experimental-strip-types src/lib/scripts.test.mjs                # saved-script quoting/wrapper, runs real sh/bash
node --experimental-strip-types src/server/modules/ai/stream.test.mjs   # also loop/messages/tool-schemas.test.mjs: AI stream parser, loop limits, prompt order, tool args
node --experimental-strip-types src/server/modules/ai/automation-policy.test.mjs   # also runbook-rules.test.mjs: firing dedupe/cooldowns, task due, runbook diff/versions
node --experimental-strip-types src/server/modules/approvals/policy.test.mjs   # allowlist/approval globs
node --experimental-strip-types src/lib/ip.test.mjs                     # CIDR/IPv6 parsing, XFF resolution
node --experimental-strip-types src/server/modules/devices/integrity-evaluate.test.mjs   # tamper baseline rules
pnpm integrity:verify  # integrity baseline/tamper/acknowledge flow against the DB (throwaway team)
node --experimental-strip-types src/lib/host-access.test.mjs   # SSH key/account scripts under sh, bash, busybox: hostile paths, owner/mode (root-only cases need root)
node --experimental-strip-types src/server/modules/host-access/diff.test.mjs   # host access diff: baseline, unreadable parts, sudo via groups
pnpm hostaccess:verify # (stop the worker first) host access: baseline/alerts, team isolation, guard rails, dispatch held by approvals, allowlist, AI tool
node --experimental-strip-types src/lib/broker-connection-event.test.mjs   # broker plugin event parsing
node --experimental-strip-types src/lib/telegram.test.mjs   # Telegram HTML chunking/escaping, commands, callback signing
pnpm telegram:verify   # (stop the worker first) Telegram gateway vs local Bot API + AI stubs: linking, foreign/forged/replayed buttons, approvals, poller, token leaks
pnpm vuln:verify       # vulnerability scan vs a local OSV stub: findings, caching/privacy, team isolation, resolution, partial/unsupported, ignores, alerts, upgrade path
node --experimental-strip-types src/lib/vuln/match.test.mjs   # also ecosystem/severity.test.mjs: OSV ecosystems, dpkg/rpm/apk ordering, CVSS, finding diff, ignore expiry

pnpm logs:verify       # (stop the worker first) remote logs vs broker + simulated agents + AI stub: permission, isolation, audit, no stored content, reply timeout, follow, read_logs gating
node --experimental-strip-types src/lib/logs.test.mjs   # log request schema: units, times, /var/log paths, follow rules, frames
```

`dynsec:seed` reconciles role ACLs on an existing broker (`createRole` alone is a no-op for roles that exist), so new topics only need adding to `roles.ts`. Run `dynsec:verify` and `rbac:verify` after touching `infra/mosquitto/`, `server/infrastructure/mqtt/`, or the permission model. `e2e:*` scripts exercise dispatch, broadcast and revocation end to end. `./scripts/spawn-test-device.sh <name> [owner-email]` enrolls a Docker container as a throwaway device.

Scripts that import server code use `tsx --conditions=react-server --tsconfig tsconfig.worker.json`. The `react-server` condition is required because server modules import `server-only`. Copy that invocation for any new script that touches `src/server`.

## Architecture

### Data flow

1. A browser calls a Server Action (`src/app/_actions/*`). The action calls `requirePermission(...)`, validates with zod, and delegates to a service in `src/server/modules/*`.
2. Command dispatch (`commands/command.service.ts`) inserts the `Command` rows **before** publishing to MQTT, because a fast agent can return a result before the insert finishes. It publishes via `infrastructure/mqtt/publisher.ts`, either one message per device or one broadcast-group message.
3. The agent executes and publishes `result` and `status` messages.
4. The **worker** (`src/server/worker/`) is the only process that writes inbound facts to Postgres. It republishes them to Redis pub/sub (`infrastructure/events/bus.ts`).
5. `/api/events` (SSE) subscribes to Redis for the team's devices and streams `SseEvent`s to the browser.

The worker runs as a separate process with a fixed MQTT client id (`zenstier-worker`), so starting a second worker evicts the first. It also runs the timers for the stale-device/command reaper, metric retention roll-up, cron schedules, alert evaluation and audit-sink delivery (`modules/audit/`, cursor-based, at-least-once). Do not move MQTT subscription into Next.js, because each server instance would write duplicate rows and HMR would leak connections.

Prometheus metrics (`GET /api/v1/metrics`, `modules/metrics/`) authenticate with `METRICS_TOKEN` and are instance-wide, so never add team, device or command labels. The worker reports its health through a Redis heartbeat: wrap a new worker timer's job in `timed(...)` from `worker-heartbeat.ts` and add its name to `WORKER_TIMERS`.

Messages can arrive out of order. A late `accepted/running` must never overwrite a terminal status. The worker enforces this with conditional `updateMany`, and the browser reducer enforces it again. Presence is fenced by `session_id`.

Results can also arrive twice or late. The agent spools final results to disk (`agent/internal/spool`) and deletes each one only after a PUBACK on the same connection, so a result can be replayed after a reconnect or restart. The worker therefore writes a terminal result only over PENDING/DISPATCHED/RUNNING or over the reaper's own TIMEOUT (`REAPER_TIMEOUT_ERROR` in `src/lib/command-status.ts`). It never writes over another real result, and skips the side effects when it doesn't write. The reaper's write is conditional too, and the browser reducer mirrors both rules.

### Beyond exec: inventory, transfers, updates, terminal

- **Inventory**: the worker sends `collect_facts` (id prefix `facts-`, no history row) when a device's facts are older than 6h. Results land in `DeviceFacts`.
- **File transfer**: file contents never cross MQTT. `file_get`/`file_put` carry a server-relative URL plus a single-use token, and the agent moves bytes over HTTP to `/api/v1/agent/transfers/{id}`. The SHA-256 is checked against the value sent over MQTT. Staging lives in `FILE_STORAGE_DIR`.
- **Self-update**: `update_agent` is accepted only if the manifest verifies against the ed25519 key embedded at build time (`buildinfo.UpdatePublicKey`). The manifest format is pinned in `agent/internal/update` and `scripts/agent-release.ts`; change both together. An install is on probation (`/var/lib/zenstier/update/probation.json`) until the new binary has connected, had its online status acked and stayed connected 20s; a guard armed before the rename (`zenstier update-guard` from `<exe>.prev`, via `systemd-run` or `setsid`) restores `.prev` on deadline, crash loop or start-limit-hit, and the restored agent reports `status.rollback`. The worker stores it in `AgentUpdateRollback`, and the rollout driver fails the device from it. Nothing in the rollback path may depend on the new binary.
- **systemd**: units are `Type=notify`. `sdnotify` sends `READY=1` before the broker connect (never gate it on the network) and `WATCHDOG=1` only while the beats/probes registered in `cli.Run` are healthy; the agent must still work under the old `Type=exec` units.
- **Firewall**: facts carry `firewall` (ufw, read from its rule files' `### tuple ###` lines) and `fail2ban` (via its Python client library). Changes are scripts built by `src/lib/firewall.ts` from zod-validated values and sent through `dispatchCommand` with `origin.firewall` (`firewall:manage`); the worker refreshes facts after each. Automatic rollback backs up ufw under `/var/lib/zenstier/firewall/rollback/<id>` and reverts via `systemd-run` (or a `setsid` sleeper) unless kept. fail2ban settings live only in `jail.d/zenstier.local`, rewritten whole and guarded by the hash the facts reported.
- **TLS pins**: `agent/internal/pins` checks SPKI pins (base64 SHA-256 of the DER SPKI) after normal verification, for the broker (`mqttc`) and the dashboard (enroll, transfers, update downloads, all via the pin store's HTTP client). A delivered set (enrollment `tls_pins`, or `update_pins`, id prefix `pins-`, no history row) is only *pending* until a connection presents a key in it; never make a delivered set enforced without that. The server set comes from `AGENT_TLS_*` (`modules/devices/tls-pins.ts`, content-derived id) and the worker re-sends it on every on-connect status whose `integrity.tls_pins` does not hold it. Pin changes go through `pins.Store` → `creds.Store.Update`, the single writer of the config file.
- **Host access**: facts carry `host_access` (`agent/internal/facts/hostaccess.go`: passwd/shadow/group, sudoers with includes, authorized keys per sshd's `AuthorizedKeysFile`, `sshd -T` or parsed config; every reader is bounded, refuses symlinks/FIFOs and names failures in `errors`, and `FitHostAccess` keeps it under 64 KB). `storeFacts` calls `recordHostAccess` (`modules/host-access/`), which diffs against the stored `DeviceFacts.hostAccess` with the pure `diff.ts` (first report = baseline; parts unreadable or truncated in either report are not compared) and audits `HOST_ACCESS_*` and fires the event metrics `SSH_KEY_ADDED`/`SUDO_GRANTED`/`LOCAL_USER_ADDED`. Changes (revoke, add, lock) are scripts from `src/lib/host-access.ts` sent through `dispatchCommand` with `origin.hostAccess` (`host_access:manage`, batch column `hostAccessOp`, facts refreshed after). The key text a revoke matches comes from the inventory and is re-fingerprinted server-side, never from the client. The scripts never follow a symlink or edit a path another uid controls, and edit as the account when it controls the path. Keep them under `MAX_SCRIPT_LENGTH` (the test checks the worst case).
- **Tamper detection**: the agent attaches `integrity` (binary, unit and normalised-config hashes, config mode/owner, pins) to the on-connect status and to facts. `modules/devices/integrity.service.ts` keeps a `DeviceIntegrity` baseline; the decision is the pure `integrity-evaluate.ts` (tests in `integrity-evaluate.test.mjs`). Legitimate binary changes are only those `sendAgentUpdate` announced (`expectAgentUpdate`) or a reported rollback; a new path that replaces the agent binary must call `expectAgentUpdate` first. The normalised config view (`agent/internal/integrity`) must exclude anything the agent rewrites itself (password, pending credentials, groups; pins are reported in clear instead). Root on the host can forge all of it.
- **Remote logs** (`modules/logs/`, agent `internal/logs`): `log_query` (id prefix `logs-`, no history row) and `log_follow` read the journal (fixed `journalctl -o json` argv, never a shell; text filter in Go, literal or RE2) or a regular file confined to `/var/log` (symlinks resolved, fd re-checked via `/proc/self/fd`). Every field is validated by `logRequestSchema` in `protocol.ts` and again by the agent; caps (2000 lines, 192 KiB, 3 follows per device, idle 90s without the server's 30s keepalive, 30 min server / 1h agent max) are mirrored in `LOG_LIMITS` and `internal/logs`. A query's result is relayed by the worker (`relay.ts`) to Redis `zenstier:logs:reply:{id}`, which the request subscribed to (confirmed) before publishing, and only if `zenstier:logs:pending:{id}` names that device; follow frames use `zenstier/{id}/logs/{session}/{in,out}` and `zenstier:logs:session:{session}`. Log content must never reach Postgres, the audit log, the app log or the agent's spool; audit rows carry the filters. `device:read_logs` gates it and is read fresh; a role with a command allowlist may read logs (a fixed read cannot escape the allowlist the way a shell or file transfer can), and there is no approval hold.
- **Terminal**: `pty_open` (id prefix `pty-`) starts a shell. After that, I/O uses `zenstier/{id}/pty/{session}/{in,out}`. Input travels browser → `/api/terminal/{id}/input` → MQTT. Output travels worker → Redis `zenstier:pty:{session}` → `/api/terminal/{id}/stream`. Sessions belong to the user who opened them, not the team. Only output is recorded.

### Wire protocol

The MQTT contract is defined twice: `src/lib/protocol.ts` (zod) and `agent/internal/protocol` (Go). The two must change together. Bump `PROTOCOL_VERSION` only for breaking changes: new optional fields and new command types are additive. Note that `resultErrorCodeSchema` is a strict enum, so a new agent error code must be added there or results carrying it are dropped. Broadcast command ids are `uuidv5("{batchId}:{deviceId}")`, pinned by golden tests on both sides (`agent/internal/protocol/uuid_test.go`).

### Server layout

- `src/server/config/env.ts` validates env with zod. Add new env vars here and to `.env.example`.
- `src/server/infrastructure/`: Prisma singleton (Prisma 7 with the `@prisma/adapter-pg` driver adapter; import the client from `@/generated/prisma/...`), MQTT publisher and dynsec admin client, Redis bus, rate limiter, logger, `net/safe-fetch.ts`.
- `src/server/modules/<domain>/` holds services, schemas and repositories for auth, devices, commands, teams, tokens, schedules, alerts and ai.

### Auth, tenancy, RBAC

- `src/proxy.ts` (Next 16's replacement for middleware) only does an optimistic cookie redirect and sets CSP/HSTS. **Every Server Action and Route Handler must check auth itself**: `requirePermission()` / `getTeamContext()` in `modules/teams/context.ts`, or `requirePermissionPage()` in pages. Server Actions are reachable by direct POST.
- All data is team-owned. Every query must be scoped by `ctx.team.id`, and ids from the client (e.g. SSE `?devices=`) must be re-resolved against the team.
- Permissions are slugs in `modules/teams/permissions.ts`. Role rank is the authority rule: a member may only act on roles and members ranked below them, and `team.service.ts` enforces this. Adding a permission does not grant it to existing seeded roles, so ship an additive SQL migration as `prisma/migrations/*_grant_ai_use_to_system_roles` does.
- The login brute-force limit lives in the Auth.js `authorize()` callback in `src/auth.ts` (logic in `modules/auth/login.service.ts`) and fails closed when Redis is down. It also enforces the per-account lockout and `BLOCKED_IPS`.
- **Client IP invariant.** Every IP decision (allow/blocklists, rate-limit keys, audit `ipAddress`) goes through `infrastructure/net/client-ip.ts`, which reads `X-Forwarded-For` only as far as `TRUSTED_PROXIES` allows (Next exposes no socket address; pure logic in `src/lib/ip.ts`). Never read `x-forwarded-for` or `x-real-ip` yourself, and never let an untrusted (`trusted: false`) address grant access. A device's broker address is the TCP peer the broker plugin reports (below), never one the agent claims; agent HTTP endpoints that identify a device (file transfers) check its allowlist with `checkDeviceHttpAccess` on the `client-ip.ts` address, so without `TRUSTED_PROXIES` a restricted device's transfers are refused.
- IP restrictions (`modules/access/`): `getTeamContext` enforces the server and team lists and throws `IpAccessDeniedError`; route handlers must map it to 403, while `requirePermission`/`requirePermissionPage`/`requireTeamContext` redirect to `/access-denied`. `authenticateApi` checks the team list AND the token's own list; enrollment tokens can carry a list too. Session JWTs carry `User.sessionVersion` and the `jwt` callback refuses stale ones.
- Four-eyes approval (`modules/approvals/`): `dispatchCommand` enforces the requester's role `commandAllowlist` for every caller, then, unless `origin.approved` or `origin.scheduleId` is set, holds policy-matching commands as a `CommandApprovalRequest` and returns `outcome.approval` without publishing. Only `approval.service.ts` sets `origin.approved`, after claiming the request PENDING→APPROVED. Schedules bypass the gate, so `assertSchedulable` gates creating and resuming them instead. New dispatch paths must go through `dispatchCommand` to be covered.
  - Terminal, file push/pull and agent update do not use `dispatchCommand`, so their services call the gate themselves (`assertActionAllowed`, `holdActionIfRequired` in `approval.gate.ts`). A role with a non-empty `commandAllowlist` can never open a terminal or move files. Requests carry a `kind`; an approved TERMINAL only leaves the requester a single-use grant (`consumeTerminalGrant`); a held FILE_PUSH keeps its staged upload until decided, and approval mints the transfer token. Any new path that reaches a device must gate the same way.
  - Weakening the policy (`policyWeakenings` in `policy.ts`) becomes a POLICY_CHANGE request for a different member holding `team:manage_settings` and `command:approve`; tightening applies at once and pauses schedules it would hold whose creator cannot approve.

### Broker security (Mosquitto Dynamic Security)

Each device has its own credential. ACLs use `%u` substitution, so a device can only read its own `command` topic and write its own `result`/`status` topics. There are two backend identities: `zenstier-server` (data plane, cannot mint credentials) and `zenstier-provisioner` (control plane, cannot read results). See `infrastructure/mqtt/roles.ts` and `dynsec.ts`. Revocation goes through `deleteClient`, which also kills the live session. Broadcast groups get their own dynsec role and group with receive-only access, and the worker re-pushes `update_groups` every time a device comes online.

Credential rotation (`modules/devices/credential-rotation.ts`, agent `internal/creds`) must never lock a device out, so the broker changes last. The worker generates the password, keeps it only in memory, and sends `rotate_credential` (id prefix `cred-`, no history row). The agent persists it as pending beside the current one before answering `completed`; only then does the worker call `setClientPassword`, which kills the live session. The agent tries each candidate on an auth refusal and promotes the first that works, then reports its id as `credential_id` in the on-connect status, which completes the rotation (state on `Device.credentialRotation*`). No ack (old agent, offline, worker restart) means FAILED with the broker untouched. Web actions only mark devices REQUESTED, since only the worker receives the ack. It bypasses `dispatchCommand` and the approval gate on purpose (nothing runs on the host); `device:rotate_credential` gates it. The password must never reach the DB, logs, audit, Redis or SSE. Run `pnpm rotation:verify` after touching either side.

Device source-address policy (`modules/devices/ip-policy.ts`, `ip-observations.ts`): each device inherits `Team.deviceAllowedCidrs` or has its own `allowedCidrs`; empty means anywhere. The broker runs a custom image (`infra/mosquitto/Dockerfile`) with the `zenstier-ip-policy` plugin (`infra/mosquitto/ip-policy/*.c`), which must be loaded BEFORE dynsec in `mosquitto.conf`: it refuses a restricted username's CONNECT from an unlisted address before the password is checked and otherwise returns `MOSQ_ERR_PLUGIN_IGNORE`, so it can never admit anyone. The backend identities and `admin` are in `plugin_opt_exempt_usernames`; keep that in step with the `MQTT_*_USERNAME` values. Policies travel as `setPolicy` over `$CONTROL/zenstier-ip-policy/v1` (provisioner role, `ipPolicyControl` in `dynsec.ts`), are pushed on save (and before enabling a credential at enrollment), drop live sessions they exclude, persist in the broker's data volume, and are reconciled from the DB by the worker on every broker (re)connect and every 5 minutes. The plugin publishes `connect`/`blocked`/`kicked` events with the observed address on `$SYS/broker/zenstier/connections` (clients cannot publish under `$SYS`), which the worker turns into `Device.lastBrokerIp`, bounded `DeviceIpObservation` history, audits and the event alert metrics `NEW_DEVICE_IP`/`DEVICE_IP_BLOCKED` (`fireDeviceEventAlert`, deduped hourly; `evaluateAlerts` skips them). `device:manage_network` gates both lists. Run `pnpm deviceip:verify` and `pnpm dynsec:verify` after touching the plugin, its config or `roles.ts`.

### AI console

The AI agent (`modules/ai/`) talks to any OpenAI-compatible endpoint with function calling, and **must never gain an execution path to devices**. `runAgentTurn` / `prepareAgentTurn` + `streamAgentTurn` in `agent.service.ts` is the channel-agnostic entry point (the web route `/api/ai/chat` streams its events as NDJSON; chat gateways or alert hooks can call it from the worker with `loadAgentActor`). It checks `ai:use`, the per-user rate limit and the team's monthly token quota before any call, and records usage per model request (`AiUsage`).

- **Tools** (`tool-schemas.ts` for names/zod args/permissions, `tools.ts` for handlers) are read-only queries over the team's data, run as the human driving the session: each needs that human's permission (device:read, command:read, audit:read for audit and terminal transcripts), resolves every model-supplied id or name against `ctx.team.id`, and returns bounded text that `executeTool` wraps in one `TOOL RESULT … (untrusted data)` block (markers inside the data are defused by `neutraliseMarkers`). Never add a tool that dispatches, opens a terminal, moves files or changes settings. The only writes are `remember` (memory), `propose_command`, and `propose_runbook` / `propose_runbook_update` (drafts). A turn's `excludeTools` withholds tools both from the offer and from `executeTool`.
- **The one exception, `read_logs`**, reaches a device: it calls `queryLogs` with a fixed journal-only request (unit, relative since ≤ 7d, priority, literal filter, ≤ 200 lines; no path, regex or follow), never anything executable. It needs the human's `device:read_logs` AND the team's `aiLogAccess` (default off, `team:manage_settings`, audited in `AI_SETTINGS_UPDATED`): `executeTurn` excludes it when the switch is off, `TOOL_PERMISSIONS` when the permission is missing, and `queryLogs` re-checks both from the database on every call. Reads are audited as the human with `via: "ai"`, the session and channel. Its results reach the model for that turn only: the session stores a placeholder. Unattended runs get it under the same gates. Do not widen it (files, regex, follow, other devices' data) without the same three layers.
- **Proposal → human → dispatch.** `propose_command` only stores an `AiProposal`. Running it is `runAiProposalAction` (needs `command:execute`, only the session owner) → `runProposal` → `dispatchCommand` with the stored command text, the human as requester and `origin.ai = { sessionId, proposalId }`. The approval policy's `requireForAiProposals` (team column `approvalForAiProposals`, default on) holds such commands in every mode; turning it off is a policy weakening. The `ai` origin is kept in `dispatchOrigin` and the audit metadata.
- **Memory** (`memory.service.ts`): team notes (edits need `ai:manage_memory`) and per-user notes, always attributed. Team notes the model saves are `PROPOSED` and not injected until accepted. Memory is injected as wrapped data.
- **Sessions** are private to (team, user): every query is scoped by both. Tool results are stored truncated. The worker's `ai_retention` timer prunes per the team setting.
- **Unattended runs** (`automation.service.ts` `runUnattended`, driven by the worker's `ai_automation` timer in `automation.driver.ts`, max `AI_AUTOMATION_CONCURRENCY` in flight; pure rules in `automation-policy.ts`). Alert investigations (`investigation.service.ts`): rule opt-in `aiInvestigate`; queued from `onFire`/`fireDeviceEventAlert`, unique per (rule, device, firedAt), cooldowns per device and per rule; run as `aiRunAsUserId`, the member who turned it on (never let a member pick someone else: that borrows a higher identity). Scheduled tasks (`task.service.ts`): cron via `schedule.service` `nextRun`, run as the creator, only the creator edits or runs now, paused when the creator loses `ai:use`. Both re-check the run-as membership at run time, never get `remember`, post to the alert channels via `sendTeamNotification` with `formatAiNotification` (AI label, mentions defused), and never run proposals.
- **Runbooks** (`runbook.service.ts`, rules in `runbook-rules.ts`): edits need `ai:manage_runbooks`; model drafts (`RunbookDraft`) are invisible to search and the model until accepted; update drafts carry `baseVersion` and are refused when stale; every accepted change is a `RunbookVersion` with author, reviewer and session. `get_runbook` text goes through the normal untrusted wrapper; runbooks are retrieved by tool, never put in the system prompt.
- Message order maximises prompt-cache hits (`buildPrompt` in `messages.ts`): system prompt, team memory, roster, user memory, append-only history, the new message, this turn's tool traffic, live context last. Keep that ordering; the static system prompt must stay byte-identical.

### Telegram gateway

`modules/telegram/`: one bot per team (`TelegramGateway`, unique bot id; token sealed by `infrastructure/crypto/secret-box.ts`, never returned to the browser, logged or audited). The worker long-polls it (`poller.ts`, timer `telegram_gateway`, a Redis lock per bot) and sends approval cards to opted-in approvers. Members link with a one-time code (`/link`); `resolveLink` re-checks membership and `sessionVersion` on every use. Chat calls `runAgentTurn` as the member with `channel: "telegram"`. Buttons are `callbacks.ts` records (single-use, signed, bound to team + Telegram user); a press calls `runProposal` / `approveRequest` / `rejectRequest` as the linked member, so it is never a new path to a device. Teams with an IP allowlist get no Telegram channel. Other modules use `deliverToTelegram(userId, teamId, text, { proposalIds, approvalRequestIds })`. Telegram calls use plain fetch to the operator's `TELEGRAM_API_BASE`, not safe-fetch; never log those URLs (the token is in the path).

### Maintenance windows

`modules/maintenance/` stores team windows (`MaintenanceWindow`: scope ALL/GROUPS/DEVICES with group ids or internal device ids, ONE_OFF start/end or RECURRING UTC cron + duration + optional hard `until`); the timing rules are the pure `src/lib/maintenance.ts` (cron injected as `cronFns`; tests in `maintenance.test.mjs`). Loops use `MaintenanceLookup` (windows loaded once per team per tick). Suppression lives in the shared alert paths, not per metric: `evaluateAlerts` keeps a held breach OK with `since` kept and `AlertRuleState.suppressedAt` set, so it fires exactly once after the window if still true and never while held; `fireDeviceEventAlert` returns before the dedupe slot is used, so a new event metric is covered automatically. Neither path notifies or queues an investigation while held; `recordSuppression` counts the firing in `MaintenanceSuppression` (audit `ALERT_SUPPRESSED` once per window/rule/device). Gating is opt-in via `maintenanceOnly`: `runDueSchedules` restricts the run (command or patch, via `restrictTo`) to targets in any enabled window and skips + audits `SCHEDULE_RUN_SKIPPED` otherwise; the rollout driver marks pending devices outside a window `held` for `planNextStep`, which then waits instead of completing. Interactive dispatch never consults windows. `maintenance:manage` gates every write (Server Actions in `_actions/maintenance.ts`); reading needs `device:read`. Run `pnpm maintenance:verify` after touching alerts, schedules, the rollout driver or this module.

### Vulnerability scanning

`modules/vulnerabilities/`, pure rules in `src/lib/vuln/` (`ecosystem.ts` OS → OSV ecosystem and query keys, `severity.ts`, `match.ts` version ordering, findings diff, ignores, alert text). The worker's `vuln_scan` timer (`scan.service.ts`) scans devices whose inventory hash changed, daily, after a failure, or on `requestedAt` (Rescan). Packages carry optional `source`/`source_version` (omitted when equal to name/version, so the full list fits the 256 KiB broker limit; the agent's `Fit` trims services before packages): deb queries the source package and version, rpm the binary with epoch, apk the origin. A cut list (`packages.length < packagesTotal`) is a PARTIAL scan and resolves only findings whose package it saw. OSV is plain fetch to the operator's `VULN_OSV_URL` (`osv-client.ts`, retries on 429/5xx) and must only ever receive ecosystem/name/version or advisory ids. `VulnAdvisory`/`VulnPackageQuery` are a global cache (public data); `VulnFinding`, `VulnIgnore`, `DeviceVulnScan` are team-owned via the device. `VULNERABILITY` is an event alert metric with a severity threshold (`detailFor` on `fireDeviceEventAlert`); a device's first scan, or first in a new ecosystem, is a baseline and never alerts; ignored advisories never alert. "Upgrade affected packages" is `dispatchPackageUpgrade` in the patches module (names from the device's inventory, strict pattern, quoted) → `dispatchCommand` with `origin.patch = "packages"`. `vuln:manage` gates ignores and rescans (checked in the service too); reading needs `device:read`.

### Conventions

- `next.config.ts` sets `compress: false` because SSE requires it. `mqtt`, `ioredis` and `bcryptjs` are `serverExternalPackages`. The React Compiler is enabled.
- UI uses shadcn/ui primitives in `src/components/ui/` (Base UI, Tailwind v4).
- Outbound HTTP to user-supplied URLs (webhooks, Telegram) must go through `net/safe-fetch.ts`, which blocks SSRF.
- Cron schedules are evaluated in UTC, and missed windows are not replayed.
- `/api/v1/*` is outside the proxy (bearer clients, no 10 MB body buffering). Every route there authenticates itself: API tokens via `modules/api/api-auth.ts`, agent transfer tokens, or a session cookie plus `assertSameOrigin` for browser uploads.
- If pnpm fails with `ERR_PNPM_UNEXPECTED_STORE` (the repo sits on a different filesystem from the store), pass `--store-dir` with the `storeDir` from `node_modules/.modules.yaml`, minus its `/v11` suffix, instead of letting pnpm purge `node_modules`.
- Shell scripts share LAN IP detection through `scripts/lib/lan-ip.sh`, so that the broker cert SAN, `AGENT_MQTT_HOST` and test devices all agree on one address.
