# Installing Zenstier

Two parts: the **server** (dashboard, broker, worker) and the **agent** you put
on each managed machine.

---

## 1. Server

### Requirements

| Need | Minimum | Why |
|---|---|---|
| Docker + Compose v2 | any recent | Postgres, Redis and Mosquitto run as containers |
| Node.js | 20.9 | required by Next.js 16 |
| pnpm | 9 | `corepack enable` installs it |
| OpenSSL | 1.1+ | generates the development CA |

A Go toolchain is **not** needed — agents build inside a container.

### One command

```bash
git clone https://github.com/<you>/zenstier.git
cd zenstier
./scripts/bootstrap.sh
```

That script is idempotent and does the whole setup:

1. checks prerequisites
2. writes `.env` with freshly generated secrets, and `.env.broker` with the
   broker admin credential (both mode `0600`)
3. installs dependencies
4. generates a development CA and broker certificate
5. starts Postgres, Redis and Mosquitto, waiting for health
6. applies migrations and generates the Prisma client
7. seeds the broker's roles and the two service accounts

Create the first account in one go if you prefer:

```bash
ZENSTIER_ADMIN_EMAIL=you@example.com \
ZENSTIER_ADMIN_PASSWORD='a-strong-password' \
./scripts/bootstrap.sh
```

Then run it:

```bash
pnpm start:all      # dashboard on 127.0.0.1:3020 + MQTT ingest worker
# or during development (listens on all interfaces)
pnpm dev
```

`pnpm start` refuses to run without `AUTH_URL` in `.env`: set it to the URL
people open (for example `https://zenstier.example.com` behind your reverse
proxy). Otherwise Auth.js builds its URLs from the request's `Host` header,
which the client controls. It listens on `127.0.0.1:3020` by default
(`ZENSTIER_WEB_HOST`, `ZENSTIER_WEB_PORT` in `.env`): put a TLS reverse proxy in
front (see "Production notes"), or set `ZENSTIER_WEB_HOST=0.0.0.0` (or a LAN or
VPN address) on purpose to reach it directly.

Open the dashboard and register.

### Reachability matters

`AGENT_MQTT_HOST` in `.env` is the address agents dial, and it must match a SAN
on the broker certificate. `BROKER_BIND_IP` is the host address the broker's
port is published on (besides `127.0.0.1`). Without `ZENSTIER_LAN_IP`,
`bootstrap.sh` uses the source address of the default route and prints it.

**On a server with a public interface that address is the public IP**, and
the broker would be on the internet; bootstrap warns when the address is not
private (RFC 1918, CGNAT `100.64.0.0/10`, loopback). Choose a LAN or VPN
address instead:

```bash
ZENSTIER_LAN_IP=10.8.0.1 ./scripts/bootstrap.sh            # VPN address
ZENSTIER_LAN_IP=zenstier.example.com ./scripts/bootstrap.sh   # DNS name agents use
```

`ZENSTIER_LAN_IP` takes a comma-separated list: every entry goes into the
certificate, agents dial the first, and the broker binds to the first IPv4
entry (or the detected address when the list holds only names; set
`BROKER_BIND_IP=...` to choose it yourself).

Binding to a VPN address such as `10.8.0.1` needs that interface to exist
when Docker publishes the port, or the container fails to start after a
reboot. Either order Docker after the VPN:

```ini
# /etc/systemd/system/docker.service.d/after-vpn.conf
[Unit]
After=openvpn-server@server.service
Wants=openvpn-server@server.service
```

or let the kernel bind addresses that are not up yet:
`sysctl -w net.ipv4.ip_nonlocal_bind=1` (persist it in `/etc/sysctl.d/`).

Changing the address later: put the new one in `AGENT_MQTT_HOST` and
`BROKER_BIND_IP`, re-sign the broker certificate against the existing CA, and
recreate the broker:

```bash
RENEW_SERVER=1 ZENSTIER_LAN_IP=10.8.0.1 ./infra/certs/gen-dev-ca.sh
docker compose up -d mosquitto
```

`RENEW_SERVER=1` keeps the CA, so enrolled agents keep connecting. A CA made
by this release carries name constraints: it only vouches for private
addresses, `localhost`, `mosquitto`, `mqtt.zenstier.local` and the names and
addresses it was created with. A renewal that needs anything else (a new DNS
name, a public address) fails and leaves the working certificate in place.
List such names up front with `CA_EXTRA_NAMES=a.example.com,203.0.113.7` when
the CA is created; otherwise `FORCE=1` makes a new CA, which means
re-enrolling every agent. `CA_NAME_CONSTRAINTS=0` creates a CA without
constraints, `CA_DAYS` sets its lifetime (default 1825 days).

### Certificates and the CA key

| File | What | Who reads it |
|---|---|---|
| `infra/mosquitto/certs/server.{crt,key}` | broker certificate | the broker (the only directory mounted into it) |
| `infra/certs/ca.crt` | CA certificate | `MQTT_CA_FILE`: dashboard, worker, scripts; sent to agents at enrollment |
| `infra/certs/private/ca.key` | CA private key (0600, dir 0700) | only `gen-dev-ca.sh` |

Whoever holds `ca.key` can mint a broker certificate that every enrolled agent
trusts. In production, move `infra/certs/private/` to offline or encrypted
storage once the broker certificate is signed, and point `ZENSTIER_CA_DIR` at
it when you renew. A checkout from an older release, with `ca.key` and
`ca.crt` in `infra/mosquitto/certs/`, is migrated (moved, never regenerated)
by `gen-dev-ca.sh` or `bootstrap.sh`; bootstrap also points `MQTT_CA_FILE` at
the new path.

### Verify the install

```bash
pnpm dynsec:verify   # 15 assertions: device isolation, wildcard escapes, live revocation
pnpm rbac:verify     # 14 assertions: privilege escalation, team isolation
```

Both should report `0 failed`. They are worth running after any change to
`infra/mosquitto/` or the permission model.

### Ports

| Service | Port | Exposure |
|---|---|---|
| Dashboard | 3020 | `127.0.0.1` with `pnpm start` (`ZENSTIER_WEB_HOST`); all interfaces with `pnpm dev` |
| Mosquitto MQTTS | 8883 | `127.0.0.1` and `BROKER_BIND_IP` — agents connect here |
| PostgreSQL | 5480 | loopback only |
| Redis | 6385 | loopback only, `requirepass` (`REDIS_PASSWORD`) |

Mosquitto's plaintext 1883 listener is bound to the container's loopback and is
never published: it exists only for the healthcheck, which needs no
credential (an anonymous connection must be refused).

**UFW does not filter Docker-published ports.** Docker inserts its own
iptables rules ahead of UFW's and the INPUT chain, so `ufw deny 8883` has no
effect on the broker. That is why the port is never published on `0.0.0.0` by
default. To narrow it further (one interface, a few source addresses), use the
`DOCKER-USER` chain, which Docker evaluates before its own rules. For a broker
on the VPN address, reachable only from the tunnel and from chosen hosts:

```bash
# Packets here are already DNATed: match the original port through conntrack.
# --ctdir ORIGINAL drops only client-to-broker packets, never the replies.
iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8883 --ctdir ORIGINAL -j DROP
iptables -I DOCKER-USER -i tun0 -s 10.8.0.10 -p tcp -m conntrack --ctorigdstport 8883 -j RETURN
iptables -I DOCKER-USER -i tun0 -s 10.8.0.2 -p tcp -m conntrack --ctorigdstport 8883 -j RETURN
```

`-I` inserts at the top, so the last line runs first: the allowed sources are
listed after the `DROP` in the command order and end up above it. Persist the
rules (`iptables-persistent`, or a systemd unit ordered after `docker.service`)
and repeat with `ip6tables` if Docker has IPv6 enabled. Prefer specific
addresses to a whole VPN subnet when the VPN is also used for other access.
Per-device source restrictions inside the broker are separate; see "Where
devices may connect from".

---

## 2. Agent

### Build

```bash
pnpm agent:build     # -> agent/dist/zenstier-linux-{amd64,arm64}
```

Cross-compiles both architectures inside the `golang` image. The output is a
static binary with no runtime dependencies.

### Install on a machine

1. In the dashboard: **Devices → Enroll a new device**. Copy the command shown
   — the token appears **once**.
2. Copy the binary to the target, put the token in a root-only file, and run
   the installer:

```bash
sudo install -m 0600 /dev/null /root/zenstier.token
sudo sh -c 'cat > /root/zenstier.token'     # paste the token, then Ctrl-D
sudo ./install.sh --token-file /root/zenstier.token --server https://<dashboard> \
     --server-pin <pin> --source ./release-dir
sudo rm /root/zenstier.token
```

**Keep the token off the command line.** An argument is readable by every
local user (`ps`, `/proc/<pid>/cmdline`) while the command runs, and lands in
shell history and sudo's log. Both `install.sh` and `zenstier enroll` read it
from `--token-file FILE`, from stdin with `--token -`, or from
`$ZENSTIER_ENROLL_TOKEN` (sudo drops that variable unless you pass
`--preserve-env=ZENSTIER_ENROLL_TOKEN`). `--token <value>` still works and
prints a warning. `install.sh` hands the token to `zenstier enroll` in its
environment, never in its arguments. The token is single-use, so it stops
mattering once enrollment succeeds, but a failed run leaves it valid until it
expires.

Use the `install.sh` that `pnpm agent:release sign` wrote into `agent/dist/`:
it has your release public key embedded and refuses a binary unless
`SHA256SUMS` is present and `SHA256SUMS.sig` verifies against that key
(OpenSSL ≥ 3.0 on the target; `--insecure-skip-signature` for labs). The check
is only as good as the copy of the script you run, so get it over a channel
you trust. It installs to `/usr/local/bin/zenstier`, enrolls, writes
`/etc/zenstier/config.yaml` (`0600`, root-owned) and enables the systemd unit.

Enrollment happens **before** the service is enabled, so a failure leaves a
binary behind rather than a crash-looping daemon.

**The enrollment channel must be authenticated.** Its answer names the broker,
its CA and the key that signs commands, so whoever can answer it owns the
host. `zenstier enroll` therefore refuses a plain `http://` server unless you
pass `--insecure-http`, and an `https://` server without `--server-pin` unless
you pass `--insecure-no-pin` (any CA in the system store is then trusted). The
dashboard's install command adds the pin when `AGENT_TLS_SERVER_PINS` or
`AGENT_TLS_SERVER_CERT_FILE` is set, and otherwise shows which `--insecure-*`
flag it needs and why. Keep `--insecure-http` for a lab or a VPN-only
network you control.

### Manual install

```bash
sudo install -m 0755 zenstier-linux-amd64 /usr/local/bin/zenstier
# The leading space keeps the line out of history (HISTCONTROL=ignorespace).
 printf '%s\n' 'zst_ent_...' | sudo zenstier enroll --token - --server https://<dashboard> --server-pin <pin>
sudo install -m 0644 zenstier.service /etc/systemd/system/
sudo systemctl enable --now zenstier
zenstier status
```

### Which unit file?

- **`zenstier.service`** — the default. Runs as root and is deliberately *not*
  systemd-sandboxed: sandboxing is inherited by every spawned command, so
  `ProtectSystem=strict` breaks `apt`, `NoNewPrivileges` breaks `sudo`, and
  `SystemCallFilter` blocks `mount` and `reboot`. It would break the operations
  the product exists to perform while barely inconveniencing an attacker who
  already has command execution.
- **`zenstier-restricted.service`** — hardened, for monitoring-only fleets.
  Administrative commands *will* fail under it. That is the trade. Its
  `/usr/local/bin` is read-only, so remote self-update is refused unless you
  add it to `ReadWritePaths=`. The agent still runs as root, so the sandbox is
  not what stops remote execution: install with `install.sh --restricted` (or
  `zenstier enroll --restricted`), which also writes the restricted allow list
  below.

### Local allow list

What the dashboard may do on a host at all is decided on the host, in
`/etc/zenstier/config.yaml`. Nothing the server sends can change it:

```yaml
allow:
  exec: false           # shell commands, including firewall, SSH key and patch changes
  pty: false            # terminals
  file_transfer: false  # file push and pull
  update: true          # signed self-update
  logs: true            # journal and /var/log reads
  run_as: [deploy, www-data]   # the only accounts a command may run as
```

Unset entries are allowed. `--restricted` writes the first three as `false`.
`run_as` unset means any existing account; once set, a command naming any
other account (including `root`, unless listed) is refused.
A refused command fails with `not_allowed` before anything runs; inventory,
logs (unless switched off) and control messages keep working. The device page
shows the list, hides the tabs it switches off, and a changed list counts as a
config change for tamper detection. Edit the file and restart the agent to
change it.

Both units are `Type=notify` with `WatchdogSec=90s`: the agent reports ready
once it has started (not once the broker answers, so an outage cannot fail the
start) and pings the watchdog only while its main loop, dispatcher, broker
client and terminal manager respond. A wedged agent is killed with `SIGABRT`
(goroutine dump in the journal) and restarted. Hosts installed earlier keep
their `Type=exec` unit, under which the agent works exactly as before; re-run
the installer, or add a drop-in, once they run an agent with sd_notify support:

```ini
# /etc/systemd/system/zenstier.service.d/notify.conf
[Service]
Type=notify
WatchdogSec=90s
StateDirectory=zenstier
```

### Local limits

The agent bounds what a command may ask for itself, whatever the dashboard
sends: a signed command from a compromised or misconfigured dashboard still
cannot exceed these. Defaults, overridable in `config.yaml`:

```yaml
exec:
  max_timeout: 1h          # exec timeout_sec is clamped to this
  allowed_shells: []       # empty: sh, bash, dash, ash, zsh, ksh, mksh, yash where /etc/shells lists them
  allowed_env: []          # extra variable names (or PREFIX_*) a command may set
pty:
  max_sessions: 4          # open terminals (at most 32)
  max_idle: 2h             # the dashboard's TERMINAL_IDLE_MINUTES applies when shorter
  max_duration: 12h        # the dashboard's TERMINAL_MAX_HOURS applies when shorter
transfer:
  max_bytes: 1073741824    # 1 GiB, both directions; raise it with FILE_TRANSFER_MAX_MB
  max_duration: 1h
```

- **Shell.** A command may name its shell only from that list (and
  `exec.shell` is always allowed). Anything else fails with `not_allowed`.
- **Environment.** A command may set only `ZENSTIER_*`, `LANG`, `LANGUAGE`,
  `LC_*`, `TZ`, `TERM`, `COLUMNS`, `LINES`, `NO_COLOR`, `DEBIAN_FRONTEND`,
  `DEBIAN_PRIORITY`, `APT_LISTCHANGES_FRONTEND`, `NEEDRESTART_MODE` and
  `NEEDRESTART_SUSPEND`, plus what `exec.allowed_env` adds. Variables that make
  a program load code or configuration from elsewhere are refused even if
  configured: the dynamic loader (`LD_*`, `DYLD_*`), glibc (`GCONV_PATH`,
  `GLIBC_TUNABLES`, `MALLOC_*`, `LOCPATH`, `NLSPATH`, resolver variables,
  `TMPDIR`, `TZDIR`), shell start-up (`BASH_ENV`, `ENV`, `BASH_FUNC_*`,
  `SHELLOPTS`, `BASHOPTS`, `PS4`, `IFS`, `CDPATH`), interpreters (`PYTHON*`,
  `PERL5*`, `RUBYOPT`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`, `OPENSSL_CONF`, ...),
  helper programs (`PAGER`, `EDITOR`, `LESSOPEN`, `GIT_*`) and the agent's own
  `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`. A command carrying one is refused
  whole, never run with it dropped.
- **Account.** `run_as` must be an existing account (else `run_as_failed`) and,
  with `allow.run_as` set, a listed one.
- **Transfers.** A file larger than `transfer.max_bytes` is refused in either
  direction; a command without a size gets this limit, never an unbounded
  download. Paths are resolved one directory at a time: a symlink is followed
  only when root owns it and it sits in a directory only root can write
  (`/var/run`, merged-`/usr`, `/etc/resolv.conf`), so a link another account
  planted cannot redirect a write or a read. Only regular files are read or
  replaced; a download lands through a `0600` temp file in the checked
  directory.

### Result spool

The agent writes every final command result to `/var/lib/zenstier/spool/`
(directory `0700`, files `0600`) before publishing it, and deletes the file
once the broker acknowledges it. Results finished while the broker was
unreachable are replayed on reconnect and after an agent restart, so the
dashboard shows the real outcome, even when the worker had already marked the
command as timed out. Inventory, terminal-open and group-membership replies are
not spooled. The spool is bounded; when a limit is hit the oldest results are
dropped with a log line. Defaults, overridable in `config.yaml`:

```yaml
spool:
  dir: /var/lib/zenstier/spool
  max_entries: 1000
  max_bytes: 67108864   # 64 MiB
  max_age: 24h
```

If the directory cannot be created the agent logs a warning and runs without
it. The restricted unit already allows writes to `/var/lib/zenstier`.

### Uninstall

```bash
sudo zenstier uninstall
sudo systemctl disable --now zenstier
sudo rm /etc/systemd/system/zenstier.service
```

`uninstall` removes the config directory as a whole only when it is the
agent's own (`/etc/zenstier`: named `zenstier`, holding only regular files,
not a home directory). With `--config` somewhere else it removes just that
file (after checking it is an agent config), its `.tmp` and the CA file the
config names next to it. State in `/var/lib/zenstier` (result spool, update
and firewall rollback data) is left in place; remove it by hand if you want.

---

## 3. Try it without real machines

Throwaway devices as containers — a normal Debian userland with the agent
installed, so commands behave as they would on a real host:

```bash
./scripts/spawn-test-device.sh web-01
./scripts/spawn-test-device.sh db-01
docker rm -f zenstier-dev-web-01     # tear one down
```

They enroll over the dev dashboard's plain http (the container passes
`--insecure-http`), get the command-signing certificate in the enrollment
answer, and need the dashboard's `COMMAND_SIGNING_*` set (bootstrap does it).
`ZENSTIER_ENROLL_FLAGS=--restricted` spawns a restricted one.

---

## Optional: AI console

Any OpenAI-compatible endpoint. Add to `.env` and restart:

```bash
AI_BASE_URL=http://localhost:11434     # required, no default: Ollama, vLLM, OpenAI, DeepSeek…
AI_API_KEY=sk-...
AI_MODEL=llama3.1
AI_RATE_LIMIT_PER_HOUR=60
```

**Choose the endpoint deliberately.** Everything the assistant reads for a
team goes to `AI_BASE_URL`: command output, inventory, audit entries, terminal
recordings, and device logs where a team turns log access on. A model you run
yourself keeps that on your network; a hosted provider receives it. There is
no default endpoint: setting `AI_API_KEY` without `AI_BASE_URL` stops the
dashboard at startup with a message saying so (upgrading from a release that
defaulted to `https://api.deepseek.com`: add that line explicitly if it is
what you were using). The endpoint's host is shown in the AI console's title
bar and under **Team settings → AI assistant**.

Optional agent settings (defaults shown):

```bash
AI_TOOLS=auto                  # "off" for providers without function calling
AI_MAX_TOOL_ROUNDS=8           # read-only tool rounds per message
AI_TURN_TIMEOUT_SEC=120
AI_TURN_TOKEN_BUDGET=200000    # prompt + completion tokens per message
AI_ALLOWED_MODELS=             # comma-separated models a team may pick; empty = any
AI_PRICE_INPUT_PER_MTOK=0      # for the usage page's cost estimate; 0 hides it
AI_PRICE_CACHED_INPUT_PER_MTOK=
AI_PRICE_OUTPUT_PER_MTOK=0
```

The assistant is an agent: it investigates with **read-only** tools (devices,
metrics, inventory, firewall facts, alerts, compliance, command history, and
for members with `audit:read` the audit log, and for members with
`terminal:read_transcripts` terminal recordings), keeps
conversations, remembers notes, and proposes commands. **It cannot run
anything.** A proposal is only a record. A human reviews it, picks the
targets and clicks Run; the command then goes through `dispatchCommand` as
that human, so `command:execute`, the role allowlist, the approval policy,
the rate limit and the audit trail all apply. By default the approval policy
also holds every AI-proposed command for a second member, whatever the mode
(**Team settings → Command approval**); turning that off is a policy change
that another approver must accept.

Each tool runs with the permissions of the member asking, sees only that
team's data, and its output is handed to the model as untrusted data.
Memory notes are attributed; notes the assistant saves for the whole team
wait until a member with **Edit team AI memory** (`ai:manage_memory`, Owner
and Admin by default) accepts them. **Team settings → AI assistant** sets the
model, a monthly token quota and conversation retention; the **AI console →
Usage** page shows tokens, cache hits, tool calls and estimated cost per day,
member and model.

Grant the `ai:use` permission under **Team → Roles & permissions**. Owner,
Admin and Operator receive it by default.

### Alert investigations, scheduled AI tasks, runbooks

These run in the worker (timer `ai_automation`, every 30s) with the same
read-only agent and limits. Settings (defaults shown):

```bash
AI_AUTOMATION_CONCURRENCY=2       # unattended runs at once
AI_INVESTIGATION_COOLDOWN_MIN=30  # per device and per rule
```

- **Investigate with AI** (Alerts page, per rule): when the rule fires, the
  assistant investigates once per firing and posts an AI diagnosis as a
  follow-up on the rule's alert channels, labelled as AI output. It runs with
  the permissions of the member who turned it on; if that member leaves or
  loses `ai:use`, the investigation is skipped and the reason shown.
  Investigations are rate-limited per device and per rule, at most 5 wait per
  team, and ones that wait over 15 minutes are dropped.
- **AI tasks** (`/dashboard/ai/tasks`): a prompt on a cron schedule (UTC,
  missed windows not replayed), run as its creator, results stored and
  optionally sent to the team channels. A task pauses itself if its creator
  can no longer use the assistant. Only the creator edits it or runs it now.
- **Runbooks** (`/dashboard/ai/runbooks`): team procedures the assistant can
  search and read. It may draft new runbooks or changes; a member with
  **Manage runbooks** (`ai:manage_runbooks`) accepts, edits or rejects them.
  Every version records who wrote it and from which AI session.

Unattended runs count against the member's hourly limit and the team quota,
cannot write memory, and never run a proposed command: proposals wait in the
AI console for that member to review. Turning these on needs **Automate the
assistant** (`ai:automate`). Both new permissions go to Owner and Admin.

> Adding a permission to the catalogue does not retroactively grant it to roles
> that were seeded by an older version. If you add your own permissions later,
> ship an additive SQL migration the way
> `prisma/migrations/*_grant_ai_use_to_system_roles` does.

## Optional: chat with the assistant from Telegram

Members can talk to the AI assistant from a private Telegram chat. The worker
long-polls the bot (`getUpdates`), so the dashboard needs no public URL and no
webhook. Requires a configured AI provider (above).

1. In Telegram, open `@BotFather`, send `/newbot`, and copy the token. Use a
   separate bot for each team (a bot can serve only one team), and not the
   bot you use for alerts if that one has a webhook.
2. **Team settings → Telegram gateway** (needs `team:manage_settings`): paste
   the token. Zenstier checks it with Telegram, removes any webhook on the
   bot, and stores it encrypted (AES-256-GCM, key derived from `AUTH_SECRET`).
   It is never shown again or sent to the browser. Changing `AUTH_SECRET`
   makes it unreadable: paste it again afterwards.
3. Each member opens **Security → Telegram**, clicks **Link Telegram** and
   sends `/link ABCD-EFGH` to the bot (or opens the t.me link and presses
   Start). The code works once, for 10 minutes; guesses are rate limited.

In the chat, plain messages go to the assistant as that member, with the same
permission (`ai:use`), rate limit and token quota as the web console; `/new`
starts a fresh conversation, `/unlink` disconnects, `/help` lists commands.
Commands the assistant proposes arrive with **Run** and **Dismiss** buttons.
Run is the member's own click: it goes through the same path as the
console's Run (role allowlist, approval policy, audit, marked as an AI
proposal), on the devices the card names. Approvers can tick **Send me new
approval requests** to get Approve/Reject buttons; those call the approval
service as them, so no self-approval, role and kind checks and expiry apply.

Security model:

- Only linked Telegram accounts are served. Anyone else gets one generic
  reply per hour and nothing more. Group chats are refused (the bot leaves).
- A link is bound to one team, member and Telegram user, re-checked on every
  message (still a member, current role), and ends on **Sign out
  everywhere**, on `/unlink`, from the Security page, or when the bot is
  removed.
- Buttons carry an opaque, signed, expiring reference (no database ids) bound
  to the team and Telegram user they were sent to, backed by a single-use
  server-side record. Another user's press, a press on another team's bot, an
  edited or replayed button are all refused. The model never presses
  anything; only an update from the linked human does.
- A team with an **IP allowlist** gets no Telegram channel: messages come
  from Telegram's servers, so the member's address cannot be checked.
- If Telegram rejects the token (revoked in BotFather), the gateway stops and
  the settings card says why; saving a new token resumes it.

`TELEGRAM_API_BASE` also applies here. `pnpm telegram:verify` runs the suite
against local stubs of Telegram and the AI provider.

## Optional: single sign-on (OIDC)

Any OpenID Connect provider: Keycloak, Authentik, Google, Entra ID, Okta.
Register `<dashboard URL>/api/auth/callback/oidc` as the redirect URI, then
add to `.env` and restart:

```bash
OIDC_ISSUER=https://sso.example.com/realms/main
OIDC_CLIENT_ID=zenstier
OIDC_CLIENT_SECRET=...
OIDC_NAME="Company SSO"        # button label
```

Who may sign in:

- An identity already linked to an account always can.
- Otherwise the provider's email must be verified (`email_verified: true`).
  A verified address that matches an existing account links to it. Set
  `OIDC_TRUST_EMAIL=true` for providers that never send the claim (Entra ID),
  but only if the provider controls its users' addresses.
- A new address needs the same authorisation as the sign-up form (public
  sign-up, or a pending invite for that address), unless
  `OIDC_AUTO_PROVISION=true`. Use that only for a provider whose every user
  should have access, never a public one like Google.

An account that has Zenstier's two-factor authentication turned on is still
asked for its code (or a recovery code) after an SSO login: the provider's
login alone opens nothing until the code is entered on `/two-factor`, and
failed codes count towards the same lockout as password sign-ins. Accounts
without Zenstier 2FA rely on the provider's own MFA, so enforce MFA there as
well.
Provider tokens are not stored, only the account link.

## Command signing

Every command, and every terminal or live-log keystroke frame, carries an
ed25519 signature from the dashboard's **command-signing key**, and the agent
refuses anything else: unsigned, signed by another key, signed for another
device or group, expired (commands are valid for 5 minutes), replayed, or
retained on the broker. A leaked `.env`, broker password or CA key therefore
no longer reaches a shell on any host; the attacker also needs the signing key.

The agent learns the key from a **certificate** signed by your offline
**release key** (the one in `agent/keys/agent-release.pub`, embedded at build
time; see the next section). The certificate goes out in the enrollment answer
and, whenever an agent reports a different key id (on connect or in a
heartbeat), as an `update_command_key` message. The agent checks it against
the release key itself and never accepts a lower serial than the one it holds.

`./scripts/bootstrap.sh` sets all of this up on a fresh install. By hand:

```bash
pnpm agent:release keygen                      # once: release key (keep it offline)
pnpm agent:release signing-keygen --out infra/keys/command-signing.key
pnpm agent:release cert --key ~/.zenstier/agent-release.key \
  --signing-key infra/keys/command-signing.key --serial 1 \
  --out infra/keys/command-signing.cert.json   # optional: --days 365
# .env
COMMAND_SIGNING_KEY_FILE=infra/keys/command-signing.key        # 0600, read by Next and the worker
COMMAND_SIGNING_CERT_FILE=infra/keys/command-signing.cert.json
pnpm agent:build                               # agents embed the release key
```

**Rotating the signing key:** `signing-keygen` a new key, `cert` it with a
higher `--serial`, point both variables at the new files and restart (or wait
five minutes). Agents pick up the new certificate within a heartbeat and
refuse the old key from then on.

**Agents that predate signing** ignore the signature and keep working; they
are no better protected until updated. **A build without a release key**
(`agent/keys/agent-release.pub` absent) can only take the certificate at
enrollment or from `command_key:` in its config file, never remotely.
`zenstier status` shows the key in force. If the server has no key configured,
commands go out unsigned and every current agent refuses them, so set
`COMMAND_SIGNING_*` before you update agents.

The signing key is online: Next and the worker read it. Anyone with that file
and broker access can still sign commands. A separate signer process that
only signs what passed approval would be stronger; it is not built yet.

## Optional: signed agent self-update

Agents can be updated from the dashboard (**Devices → device → Update
agent**), but only to a release signed with **your** key. The dashboard and
broker cannot sign, so compromising them does not let anyone push code to your
hosts. An agent built without a key refuses every remote update.

```bash
pnpm agent:release keygen                  # private key -> ~/.zenstier/agent-release.key
                                           # public key  -> agent/keys/agent-release.pub (commit it)
pnpm agent:build                           # embeds agent/keys/agent-release.pub
# install these agents on your hosts once, the usual way

# for each later release:
make -C agent build-all VERSION=0.2.0
pnpm agent:release sign --key ~/.zenstier/agent-release.key
```

`sign` writes `zenstier-linux-<arch>.release.json` for self-update, plus
`SHA256SUMS`, its signature `SHA256SUMS.sig` and an `install.sh` with the
release public key embedded. Publish all of them under
`/downloads/<version>/`; `install.sh` refuses binaries without a valid
signature. The same key certifies the command-signing key (see above).

Keep the private key offline and backed up. Losing it means reinstalling
agents by hand to roll over to a new key. The agent refuses downgrades and
keeps the previous binary as `zenstier.prev` beside the new one.

A new release is on probation for 5 minutes. It confirms itself once it has
connected to the broker, published its online status and stayed connected for
20 seconds. Until then a guard (`zenstier update-guard`, run from
`zenstier.prev` as a transient systemd unit, or a `setsid` process without
systemd) watches it and puts the previous binary back, resets the unit's start
limit and restarts it if the deadline passes, the unit restarts 3 more times
than planned, or systemd gives up on it. The restored agent reports the
rollback; it shows on the device page and the **Updates** page, lands in the
audit log, and fails the device in a running rollout. State lives in
`/var/lib/zenstier/update/`. Only agents that already have the guard can be
rolled back this way: the first update onto such a release is unguarded. When
the agent is PID 1 of a container, the guard dies with the container and is
re-armed by the new binary on its next start, which a binary that crashes at
once never reaches. Releases are
served from `AGENT_RELEASES_DIR` (default `agent/dist`). Granting the
`device:update_agent` permission (Owner and Admin by default) controls who may
trigger an update.

## Optional: rotating device credentials

Each device's broker password is issued at enrollment. **Devices → device →
Rotate credential** replaces it; **Team → Settings → Device credentials**
rotates every device at once or on an interval (every N days, counted from
each device's last rotation or enrollment). Nothing else needs configuring:
the worker sends rotations a few at a time, to online devices only.

The order makes a lockout impossible: the agent saves the new password beside
the old one and acknowledges, and only then does the broker switch, which
makes the agent reconnect. The agent falls back to the old password until the
new one has worked once. An agent that does not acknowledge within a minute,
including any agent older than this feature, is reported as failed and keeps
its old password; update it and try again. The new password is never stored
by the server (the token keeps a bcrypt hash, as at enrollment).

`device:rotate_credential` (Owner and Admin by default) controls who may
rotate; the interval needs `team:manage_settings`. `pnpm rotation:verify`
checks the whole flow against the running broker, database and Redis.

## Optional: TLS pinning for agents

By default an agent accepts any broker certificate that chains to its CA
file, and any dashboard certificate the system trust store accepts. Pinning
narrows that to specific public keys, checked **after** normal verification
(chain and host name still have to pass).

A pin is the base64 SHA-256 of a certificate's public key (SPKI), the value
curl calls `--pinnedpubkey sha256//<pin>`:

```bash
pnpm tls:pin infra/mosquitto/certs/server.crt   # broker (bootstrap prints it too)
pnpm tls:pin /etc/ssl/zenstier/fullchain.pem     # dashboard, the first cert is the leaf
pnpm tls:pin --key next.key                      # a key you have not deployed yet
```

```bash
AGENT_TLS_BROKER_CERT_FILE=infra/mosquitto/certs/server.crt  # its pin is always included
AGENT_TLS_BROKER_PINS=<pin of the next key>                   # optional extras, comma-separated
AGENT_TLS_SERVER_CERT_FILE=/etc/ssl/zenstier/fullchain.pem
AGENT_TLS_SERVER_PINS=
```

The set goes to new agents in the enrollment response, and to existing agents
(`update_pins`) every time they connect until they hold it. An agent never
enforces a delivered set straight away: it keeps it **pending** beside the set
it enforces, accepts either, and switches when a connection presents a key in
the new set. So a typo in a pin never cuts a device off; the device page shows
it as pending.

To rotate a certificate:

1. Generate the new key, add its pin to `AGENT_TLS_*_PINS` and restart the
   dashboard and worker. Agents pick the set up on their next connect (the
   current key's pin stays in via `*_CERT_FILE`).
2. Wait until the device pages show the set as held (enforced or pending) on
   every device. A device that was offline for the whole of step 1 and 2 only
   knows the old key, and step 3 would leave it unable to connect.
3. Deploy the new certificate and update `*_CERT_FILE`. Agents switch to the
   new set on their next connection; then drop the old pin.

An enrollment can also pin the dashboard for the enrollment request itself:
the install command shows `--server-pin <pin>` when the dashboard is served
over https and `AGENT_TLS_SERVER_*` is set (`install.sh` passes it on and pins
its downloads too). A plain `http://` dashboard cannot be pinned, and the
agent refuses to enroll over it without `--insecure-http`; it ignores server
pins for it and logs a warning. Leaving the variables unset
delivers nothing; agents that were pinned keep their pins.

## Optional: agent tamper detection

Agents report, on every connect and with each inventory collection, the
SHA-256 of their running binary, of their systemd unit and drop-ins, and of a
normalised view of the security-relevant config (broker, CA file and its
content, server URL, execution limits; not the password, groups or pins,
which the agent rewrites itself), plus the config file's mode and owner and
their TLS pins. The first report is the device's baseline.

A later change Zenstier did not make marks the device **tamper suspected**:
a binary other than the one `update_agent` or a rollout sent (or the one an
automatic rollback restored), an edited unit or config, or pins Zenstier did
not deliver. A binary that differs from the signed release for its own
version and arch is suspicious from the first report; every signed release
the server has offered is remembered for this. Unsigned (dev) builds are
simply baselined.

A suspicion is audited, fails the **Agent integrity verified** compliance
rule, and fires **Agent tamper suspected** alert rules (webhook and Telegram,
like any alert). It stays until someone with `device:manage_integrity` (Owner
and Admin by default) clicks **Accept as new baseline** on the device page.

This catches drift and careless tampering. It does **not** stop an attacker
with root on the host, who can make the agent report whatever they like.
`pnpm integrity:verify` exercises the server side against the database.

## Optional: vulnerability scanning

On by default. The worker (timer `vuln_scan`, every 2 minutes) matches each
device's package inventory against public advisories from
[OSV](https://osv.dev): Ubuntu, Debian, AlmaLinux, Rocky Linux and Alpine.
Other systems are shown as **OS not supported**, not as an error. A device is
scanned when its inventory changes, once a day so that newly published
advisories reach unchanged hosts, 30 minutes after a failed scan, and when
someone clicks **Rescan**. Findings are on **Vulnerabilities** and on each
device page.

**What leaves your server.** Only the worker talks to OSV, and it sends only
the ecosystem (for example `Ubuntu:22.04:LTS`), package name and version, plus
advisory ids when it fetches their details. No hostnames, device names, IP
addresses or team data are sent. Answers are cached for all teams (a day for
package lookups; advisory details until OSV reports them modified), so a fleet
of identical hosts costs one lookup per distinct package.

| Variable | Default | |
|---|---|---|
| `VULN_SCAN_ENABLED` | `true` | `false` stops all scanning and OSV traffic; existing findings stay visible |
| `VULN_OSV_URL` | `https://api.osv.dev` | Point at a mirror or an internal proxy that serves the same API (`/v1/querybatch`, `/v1/query`, `/v1/vulns/{id}`) |

Advisories are matched the way each distribution publishes them: the source
package and full version (with epoch) on Debian and Ubuntu, the binary package
with its epoch on AlmaLinux and Rocky, the origin package on Alpine. Agents
older than this release report only binary names, so Debian/Ubuntu packages
whose source name differs are missed until the agent is updated. The agent
fits its inventory into the broker's 256 KiB message limit, which holds a
typical host of 2500 packages; a larger list is cut and the scan is marked
**partial** (findings for packages beyond the cut are left as they were).

Severity is the distribution's own rating when it gives one (Ubuntu priority,
Debian urgency, the "Important"/"Moderate" of AlmaLinux and Rocky), otherwise
the highest CVSS v3 or v2 base score; CVSS v4-only advisories show as
unrated.

- **Accepting a risk.** Members with `vuln:manage` (Owner and Admin by
  default) can ignore an advisory on one device or team-wide, with a reason
  and an optional expiry. It is audited, hidden from the open counts and never
  alerts. Seeing findings needs only `device:read`.
- **Alerts.** An alert rule on **New vulnerability** fires when a scan finds
  new advisories at or above its severity, one notification per device per
  scan. A device's first scan (and the first after a release upgrade) is its
  baseline and never alerts.
- **Upgrading.** **Upgrade affected packages** upgrades the installed packages
  behind findings that have a released fix. It needs `device:patch` and goes
  through the normal command path, so role command restrictions and the
  approval policy apply, and the inventory is refreshed afterwards.

`pnpm vuln:verify` exercises the scanner against a local stub of the OSV API.

## Remote logs

The **Logs** tab on a device page reads the systemd journal (by unit, time
range, priority, boot, kernel only) or a regular file under `/var/log`, as a
one-off query (up to 2000 lines) or a live follow. It needs
`device:read_logs` (Owner and Admin by default; grant it deliberately, logs
often hold secrets) and an agent built with remote logs; older agents are
reported as too old. Hosts without `journalctl` can still read files.

Nothing runs a shell: the agent builds a fixed `journalctl -o json` argv from
validated fields, filters text itself (literal or RE2), refuses paths that
resolve outside `/var/log`, and caps lines, bytes and duration (a live view
lasts at most 30 minutes, three per device, four per member). Each read is
audited with its filters; the log content is relayed through Redis and never
stored. Run `pnpm dynsec:seed` after upgrading: live views need the new
`zenstier/+/logs/+/{in,out}` ACLs. `pnpm logs:verify` exercises the whole
path against your broker, database and Redis.

**AI access.** The assistant's `read_logs` tool (journal only, at most 200
lines from the last 7 days) is off until someone with `team:manage_settings`
ticks **Let the assistant read device logs** under Team settings → AI
assistant. It then works for members who hold `device:read_logs`, in the
console, Telegram, alert investigations and scheduled tasks. What it reads is
sent to your AI provider.

## SSH keys, local accounts and sudo

Agents include who can get onto the host in each inventory collection (every
6 hours, on **Refresh**, and after every change made from Zenstier): local
accounts from `/etc/passwd` (password state and expiry when `/etc/shadow` is
readable), members of `sudo`/`wheel`/`admin`, the effective rules and
principals of `/etc/sudoers` and its includes, every authorized key in the
files sshd reads (`AuthorizedKeysFile`, default `~/.ssh/authorized_keys` and
`authorized_keys2`) and the main sshd settings (from `sshd -T`, or the config
files when that is unavailable). Agents from before this release report none
of it; update them to get the **Access** tab.

The device page's **Access** tab shows it with warnings (root password login,
password authentication, empty passwords), and **SSH keys** in the sidebar
answers "which hosts carry this key?" across the team. Reading needs
`device:read`. Revoking a key (on one host, or everywhere it appears), adding
a key to an account on chosen hosts and locking an account need
`host_access:manage`, which the Owner and Admin roles get with the migration.
These changes are shell scripts sent through the ordinary command path, so
the role's command allowlist and the four-eyes approval policy apply to them
(a role with an allowlist cannot make them at all). Changes that touch root,
or remove an account's last key, ask for confirmation first. A file is edited
atomically, keeping its owner and mode; symlinked or foreign-owned paths are
refused, and a path the account itself controls is edited as that account.

Each report after the first is compared with the previous one: keys,
sudo grants and accounts that appear or disappear are audited, and fire the
**SSH key added**, **Sudo granted** and **Local account created** alert rules
(create them under Alerts). The first report is the device's baseline.

Under `zenstier-restricted.service`, `ProtectHome=read-only` still lets the
agent read home directories, but a home on a filesystem it cannot reach is
shown as "unreadable" rather than as having no keys. `pnpm hostaccess:verify`
exercises the server side against the database.

## Optional: alert delivery

Alerts are recorded regardless; these just decide where they are *sent*.
Configure under **Alerts → Where alerts are sent**, then use **Send test
alert** to confirm before relying on it.

- **Webhook** — Slack, Discord, or any JSON receiver. One URL suits all three:
  the payload carries a rendered `text` field and structured data.
- **Telegram** — create a bot with `@BotFather`, add it to your group, then
  read the chat ID from `api.telegram.org/bot<token>/getUpdates`. The token is
  stored write-only, sealed with a key derived from `AUTH_SECRET` (like the
  Telegram gateway's), and never rendered back. Rotating `AUTH_SECRET` makes
  it unreadable: enter it again afterwards.

If the official Telegram host is blocked where you run Zenstier, point
`TELEGRAM_API_BASE` at a mirror.

## Optional: maintenance windows

**Maintenance** in the sidebar lists planned periods of disruption: one-off
(start and end) or recurring (a cron expression in UTC plus a duration, with
an optional end date), covering all devices, some groups or some devices. A
device or group page also has **Start maintenance now** for 1 to 24 hours.

- **Alerts**: while a window with *Hold back alerts* is open, threshold,
  offline, compliance, tamper and event alerts on its devices do not notify
  and queue no AI investigation. Each held firing is recorded (Alerts and
  Maintenance pages show them, and the first per window, rule and device is
  audited as `ALERT_SUPPRESSED`). When the window closes, a condition that
  still holds fires once, at the next evaluation.
- **Changes**: schedules, patch schedules and agent rollouts can be marked
  *only inside a maintenance window*. A run then goes only to targets in a
  window; with none, it is skipped and recorded (`SCHEDULE_RUN_SKIPPED`) and,
  like any missed run, not replayed. A rollout holds devices outside a window
  until their next one; updates already sent are not interrupted. Commands
  run by hand are never blocked.

Managing windows needs `maintenance:manage` (Owner and Admin by default; the
`grant_maintenance_manage_to_system_roles` migration adds it to existing
teams). Because a window silences alerts, every change is audited and the
Alerts page names any window holding alerts back, who opened it and until
when. One-off windows last at most 14 days and recurring occurrences at most
24 hours. Nothing needs configuring: the worker's existing alert, schedule
and rollout timers apply windows. `pnpm maintenance:verify` exercises it all
against the database.

## Optional: audit log export and SIEM streaming

The audit log leaves Zenstier in three ways. All need `audit:read` to read,
and all emit the same event object (`id`, `time`, `action`, `summary`,
`detail`, `actor`, `target`, `metadata`, `ipAddress`, `userAgent`).

- **Download.** **History → Export audit log** gives CSV or JSON Lines,
  filtered by UTC date range, action and actor. Cells that a spreadsheet
  would treat as a formula are prefixed with `'`. Each export is itself
  recorded as *Audit log exported*.
- **REST API.** `GET /api/v1/audit` with a token holding `audit:read`.
  Filters: `since`, `until` (ISO 8601), `action`, `actor` (email), `order`
  (`desc` by default, or `asc`), `limit` (up to 500). Pass `nextCursor` back as
  `cursor` until it is `null`. To tail with `order=asc`, also set `until` to
  about a minute ago, so a row still being committed is not stepped over.
- **Streaming.** Under **Team → Settings → Audit log streaming**, members
  with `team:manage_settings` add an HTTPS endpoint. The worker POSTs signed
  JSON batches to it.

The endpoint must use `https://` and goes through the same SSRF guard as alert
webhooks. Private addresses and plain `http://` are accepted only with
`ALLOW_PRIVATE_WEBHOOKS=true`. No custom headers are sent apart from the
signature, so a collector that needs its own token can take it in the URL.
Syslog is not supported. Point the stream at an HTTP input on your collector
instead, such as the `http` input of Logstash or Fluent Bit, or Vector.

### Delivery

- Up to 100 events per POST, oldest first. Events go out about 30 seconds
  after they are recorded, and each stream is checked every 15 seconds.
- **At-least-once.** A stream's position only advances after a `2xx`. If the
  worker stops between your `2xx` and saving the position, the batch is sent
  again. Deduplicate on the event `id`. Nothing is skipped.
- Any other response fails the batch, redirects included (they are not
  followed). Retries back off from 30 seconds, doubling up to once an hour,
  and the failure count, last error and next retry are shown in settings.
  Streams are never disabled automatically, and undelivered events wait in
  the audit log. **Pause** stops delivery and **Resume** retries at once.
- **Send test event** posts one event with `"type": "audit.test"` and does not
  move the position.

```http
POST /your/path HTTP/1.1
Content-Type: application/json
User-Agent: Zenstier-Audit/1
X-Zenstier-Event: audit.batch
X-Zenstier-Delivery: 5d0c…            (random per attempt, for your logs)
X-Zenstier-Timestamp: 1765440000      (Unix seconds)
X-Zenstier-Signature: v1=3f9a…        (hex HMAC-SHA256)

{"type":"audit.batch","version":1,"deliveryId":"5d0c…","sentAt":"2026-12-11T08:00:00.000Z",
 "team":{"id":"…","name":"Ops"},
 "events":[{"id":"cm…","time":"2026-12-11T07:59:21.402Z","action":"COMMAND_DISPATCHED",
            "summary":"Command dispatched","detail":"uptime · 2 devices",
            "actor":{"id":"…","email":"ana@example.com","name":"Ana"},
            "target":{"type":"batch","id":"…"},"metadata":{…},
            "ipAddress":null,"userAgent":null}]}
```

### Verifying the signature

The secret (`zst_sink_…`) is shown once when the stream is created or its
secret is rotated. It is never displayed again. Rotating invalidates the old
secret immediately. The signature is

    v1=<hex( HMAC-SHA256( key = secret as UTF-8, message = "{timestamp}.{raw body}" ) )>

Verify against the **raw** request body, before any JSON parsing. Compare in
constant time and reject timestamps more than 5 minutes from your clock.
Because the timestamp is inside the MAC, a captured request cannot be replayed
later under a fresh timestamp. Each retry is signed again with a new
timestamp.

```js
import { createHmac, timingSafeEqual } from "node:crypto";

function verify(secret, headers, rawBody) {
  const ts = headers["x-zenstier-timestamp"];
  const sig = headers["x-zenstier-signature"] ?? "";
  if (!ts || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  const expected = "v1=" + createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex");
  return sig.length === expected.length && timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}
```

## Optional: monitoring

`GET /api/v1/metrics` serves Prometheus metrics about Zenstier itself. They
cover the whole instance, not one team. Set a token of at least 32 characters
in `.env` and restart:

```bash
METRICS_TOKEN=$(openssl rand -hex 32)
```

While `METRICS_TOKEN` is unset the endpoint answers 404. Scrape it with that
token as a bearer credential, kept in a file readable by Prometheus:

```yaml
scrape_configs:
  - job_name: zenstier
    scheme: https
    metrics_path: /api/v1/metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/zenstier-metrics-token
    static_configs:
      - targets: ["zenstier.example.com"]
```

The page is cached for 10 seconds, so scraping faster than that only returns
the same numbers. Labels never name a team, device or command, so the series
count does not grow with the fleet. The one per-object label is the audit
sink id (`sink`).

| Metric | Labels | Meaning |
| --- | --- | --- |
| `zenstier_build_info` | `version`, `node_version` | Always 1 |
| `zenstier_process_start_time_seconds` | | Web process start time |
| `zenstier_up` | `component` = `db`, `redis` | 1 when the dependency answered this scrape |
| `zenstier_metrics_collector_success` | `collector` | 0 when a group of metrics below failed and was left out |
| `zenstier_devices` | `status` | Devices by ONLINE/OFFLINE/UNKNOWN |
| `zenstier_devices_by_agent_version` | `version` | Top 20 agent versions, the rest as `other` |
| `zenstier_commands_in_flight` | `status` | PENDING/DISPATCHED/RUNNING commands |
| `zenstier_commands_oldest_in_flight_age_seconds` | | Age of the oldest of those (0 if none) |
| `zenstier_commands_last_hour` | `status` | Commands created in the last hour, by current status |
| `zenstier_approval_requests_pending` | | Requests awaiting a decision |
| `zenstier_approval_requests_oldest_pending_age_seconds` | | Age of the oldest (0 if none) |
| `zenstier_terminal_sessions_open` | | Open terminal sessions |
| `zenstier_file_transfers_active` | `status` | PENDING/IN_PROGRESS transfers |
| `zenstier_audit_sink_enabled` | `sink` | 0 when paused |
| `zenstier_audit_sink_lag_events` | `sink` | Events not yet delivered (capped at 100000) |
| `zenstier_audit_sink_consecutive_failures` | `sink` | Failed attempts since the last success |
| `zenstier_audit_sink_delivered_events_total` | `sink` | Events acknowledged by the receiver |
| `zenstier_audit_sink_last_success_timestamp_seconds` | `sink` | Last successful delivery |
| `zenstier_compliance_failing_results` | `severity` | Failing (rule, device) pairs |
| `zenstier_alerts_firing` | `metric` | Firing (rule, device) alerts |
| `zenstier_worker_up` | | 1 while the worker's heartbeat is under 45s old |
| `zenstier_worker_mqtt_connected` | | 1 while the worker is connected to the broker |
| `zenstier_worker_start_time_seconds` | | Worker process start time |
| `zenstier_worker_timer_last_run_timestamp_seconds` | `timer` | Last error-free run of `reaper`, `retention`, `scheduler`, `alerts`, `audit_sinks`, `compliance`, `file_pruner`, `rollouts`, `credential_rotation`, `ip_policy_sync`, `ai_retention`, `telegram_gateway`, `ai_automation`, `vuln_scan` |
| `zenstier_metrics_scrape_duration_seconds` | | Time the last uncached scrape took |

The worker is a separate process, so it reports through a heartbeat it writes
to Redis every 15 seconds. `zenstier_worker_up` is 0 when that heartbeat is
missing, stale, or unreadable because Redis is down. Good first alerts:
`zenstier_worker_up == 0`, `zenstier_up == 0`,
`zenstier_worker_mqtt_connected == 0`, and
`time() - zenstier_worker_timer_last_run_timestamp_seconds{timer="reaper"} > 120`.

## Optional: restricting access by IP address

Zenstier can limit where its dashboard and API are used from: per-team
allowlists and blocklists, per-token allowlists, enrollment tokens pinned to
an address range, a server-wide blocklist, and a per-account sign-in lockout.
All of it depends on one thing first.

### Tell Zenstier about your reverse proxy (`TRUSTED_PROXIES`)

Next.js does not give route handlers or Server Actions the TCP peer address.
It only fills `X-Forwarded-For` with the peer address when a request arrives
*without* that header, and passes a client-supplied one through untouched. So
when the dashboard is reachable directly, any client can claim any address,
and an IP allowlist built on that would be worthless.

`TRUSTED_PROXIES` in `.env` says how far the header can be believed:

| Value | Meaning |
|---|---|
| empty (default) | No proxy. Addresses are logged and used for rate limits, but never trusted: IP allowlists cannot be saved, and an existing one admits nobody. Blocklists still apply. |
| `1` | One reverse proxy that appends the client address to `X-Forwarded-For`. The right-most entry is the client. Use `2` for a CDN in front of nginx, and so on. |
| `127.0.0.1, 10.0.0.0/8, …` | Every proxy hop by address. Entries inside these ranges are skipped from the right; the first one outside is the client. Prefer this when an inner proxy could be reached around the outer one. |

Then make sure the proxy is the **only** way in. `pnpm start` listens on
`127.0.0.1:3020` by default, which is right for a proxy on the same machine.
If you set `ZENSTIER_WEB_HOST` to another address for a proxy elsewhere,
firewall port 3020 to that proxy: a client that reaches Next directly writes
`X-Forwarded-For` itself, and with `TRUSTED_PROXIES=1` its value would be
believed.

Proxy settings that work with `TRUSTED_PROXIES=1`:

```nginx
location / {
    proxy_pass http://127.0.0.1:3020;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    # Appends the peer address; $remote_addr (overwrite) works too.
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Caddy (`reverse_proxy 127.0.0.1:3020`) and Traefik set the header correctly
by default. `X-Real-IP` and `Forwarded` are ignored. IPv4-mapped IPv6
addresses (`::ffff:192.0.2.1`) are treated as the IPv4 address everywhere.

Check the result under **Team → Settings → IP restrictions**, which shows your
address as the server sees it.

### What can be restricted

- **Team allowlist and blocklist** (Team → Settings, needs *Manage team
  settings*). With an allowlist, members can use that team only from listed
  addresses: pages, Server Actions, the live event stream, terminals, file
  transfers, the AI console and audit downloads. Everyone is covered, Owners
  included. Saving a list that would exclude your own current address needs an
  explicit confirmation. Blocked requests land on a page naming the address,
  and each refusal is audited as *Access denied by IP restriction*, at most
  once per member, address and list every 10 minutes. Connections already
  open (the event stream, an open terminal's output) continue until they
  reconnect; the event stream reconnects at least every 10 minutes.
- **API tokens** may carry their own allowlist (for example only the CI
  runner). A request must satisfy the token's list *and* the team's.
- **Enrollment tokens** may be limited to the addresses a new machine enrolls
  from. Only enrollment is restricted; where an enrolled device may connect
  from afterwards is set separately (next section).
- **`BLOCKED_IPS`**, a comma-separated list of addresses/CIDRs, is refused at
  sign-in, by the API, at enrollment and on every team-scoped request.

**Locked out?** Anyone with a shell on the server can clear a team's lists:

```bash
pnpm access:reset <team-slug>    # without an argument, lists restricted teams
```

The slug is shown under Team → Settings as *Identifier*. The reset is written
to the team's audit log.

### Where devices may connect from

A device's broker credential (in `/etc/zenstier/config.yaml`) can be bound to
the addresses the device connects from, so a stolen copy is useless anywhere
else. Set a **team default** under Team → Settings → *Device source
addresses*, or a per-device list on the device page (*Network access* tab).
Both need *Restrict device addresses* (`device:manage_network`, granted to
Owner and Admin). An empty list means anywhere, which is the default.

- The broker refuses a restricted device connecting from an unlisted address
  before it even checks the password, and drops a live session as soon as a
  saved list excludes it. File transfers for the device are refused from other
  addresses too (that check uses `TRUSTED_PROXIES`, so set it first or the
  device's transfers are refused). The signed agent binary download is not
  device-specific and stays open.
- The address is the one the **broker** sees on the TCP connection. Behind NAT
  that is the NAT's public address. Each device page shows the last address
  and a short history; saving a list that excludes it needs a confirmation.
- Alert rules *Device on a new address* and *Device address refused* notify
  through the usual webhook/Telegram channels (once per hour per device and
  address). Changes and refusals are in the audit log.

This needs the broker image from `infra/mosquitto/Dockerfile`, which adds the
`zenstier-ip-policy` plugin to the stock Mosquitto image; `bootstrap.sh` and
`docker compose up -d --build` build it. `mosquitto.conf` must load it
**before** the dynamic-security plugin, and its `plugin_opt_exempt_usernames`
must list your `MQTT_BACKEND_USERNAME`, `MQTT_PROVISIONER_USERNAME` and
`MQTT_ADMIN_USERNAME` (in `.env.broker`) if you changed them from the
defaults. `pnpm
deviceip:verify` checks the whole path.

The broker must see real client addresses. Docker's published ports keep them
for remote clients, but connections from the Docker host itself (and from
containers on other networks) show the bridge gateway, e.g. `172.17.0.1`. A
TCP load balancer in front of the broker hides them unless it speaks the PROXY
protocol and the listener has `enable_proxy_protocol 2`.

**Locked a device out?** Clear or fix its list on the device page; the device
reconnects on its next retry. The broker itself is never restricted for the
backend identities.

### Sign-in lockout and sessions

After `LOGIN_LOCKOUT_THRESHOLD` (default 8) failed sign-ins for one email
within `LOGIN_LOCKOUT_WINDOW_MINUTES` (15), from any mix of addresses, that
email is locked for `LOGIN_LOCKOUT_MINUTES` (15). Locks apply equally to
addresses with no account, so they reveal nothing; no email is sent. The lock
is audited in each of the account's teams, and a member ranked above the
locked person can lift it early from the Members page. This is in addition to
the per-address limit of 20 failures per 15 minutes. Both are charged before
the password is checked and refunded on success, so a burst of parallel
guesses is cut at the limit rather than after it. Note that anyone who knows
an email can keep it locked; SSO sign-in is not affected.

Without `TRUSTED_PROXIES` the address is whatever the client put in
`X-Forwarded-For`, so the per-address limit alone can be dodged by changing
the header. Sign-ins from unverified addresses therefore also share one
instance-wide budget, `LOGIN_UNVERIFIED_LIMIT` (default 300 attempts per 15
minutes, successes refunded, `0` to disable). Someone spraying passwords can
use it up and hold off password sign-in for everyone not behind a trusted
proxy for that window; configure `TRUSTED_PROXIES` and it never applies.

**Sign out everywhere** (Security page) ends every session of the account,
the current one included, at its next request.

### Confirming sensitive changes (step-up)

For accounts with two-factor authentication, these need a current code from
the authenticator app even in a signed-in session: approving or rejecting a
held request, changing the approval policy, creating an API token, inviting a
member or changing a member's role, creating, editing or deleting a role (its
permissions or command allowlist), and changing the team's IP allow or block
list. The dashboard asks for the code in a dialog; once confirmed, that
browser is not asked again for 10 minutes. Recovery codes are not accepted
there, wrong codes are limited to six per 15 minutes, and "sign out
everywhere" ends the 10-minute window too. Each confirmation is audited as
"Confirmed with a code". Accounts without 2FA are not asked, which is one
more reason to turn it on for everyone who can approve or manage the team.

## Upgrading

After pulling a new version:

```bash
pnpm install
pnpm db:migrate            # prisma migrate deploy in production
pnpm dynsec:seed           # adds broker ACLs introduced by the new version
```

If the release changes `infra/mosquitto/` (the broker image or
`mosquitto.conf`), rebuild and restart the broker before the seed:
`docker compose up -d --build mosquitto`.

`dynsec:seed` is safe to re-run. It adds any ACL the running broker lacks and
leaves the rest alone.

**Upgrading: `pnpm start` now needs `AUTH_URL` and binds to loopback.** Add
`AUTH_URL=<the URL users open>` to `.env`, and either keep the dashboard
behind a reverse proxy on the same host or set `ZENSTIER_WEB_HOST` to the
address it used to be reached on (it was `0.0.0.0`). Until `AUTH_URL` is set
the dashboard stops at startup with a message saying so.

**Upgrading from a release that stored TOTP secrets in clear.** Secrets are
now sealed with a key derived from `AUTH_SECRET`. Old rows keep working and
are sealed the first time each account uses its code; run `pnpm totp:seal`
once to seal the rest straight away (safe to repeat, and beside a running
dashboard). Rotating `AUTH_SECRET` afterwards makes the sealed secrets
unreadable: those accounts sign in with a recovery code and enrol again.

**Upgrading from a release before `.env.broker`.** Rerun
`./scripts/bootstrap.sh`; it keeps your secrets and migrates in place:

- moves `MQTT_ADMIN_USERNAME`/`MQTT_ADMIN_PASSWORD` from `.env` into
  `.env.broker` (0600);
- moves `ca.key`/`ca.srl` to `infra/certs/private/` and `ca.crt` to
  `infra/certs/` (the same files, so agents are unaffected) and updates
  `MQTT_CA_FILE`;
- adds `BROKER_BIND_IP` (from `AGENT_MQTT_HOST`) so the broker stops listening
  on `0.0.0.0`.

Then recreate the broker so the new port binding and healthcheck apply
(`docker compose up -d mosquitto`) and restart the dashboard and worker.

**Upgrading from a release before the Redis password and container
hardening.** `docker compose` refuses to start without `REDIS_PASSWORD`, so:

1. Rerun `./scripts/bootstrap.sh`. It adds `REDIS_PASSWORD` to `.env` and puts
   the same password into `REDIS_URL` (`redis://:<password>@localhost:6385`).
   By hand: generate an alphanumeric password, add `REDIS_PASSWORD=<it>` and
   change `REDIS_URL` to carry it.
2. `docker compose up -d --build` recreates all three containers: Redis with
   `requirepass`, and every service as a non-root user with no capabilities,
   `no-new-privileges` and a read-only root filesystem, on digest-pinned
   images. Redis holds nothing durable (the event bus, rate limits, locks), so
   recreating it loses nothing that matters. Postgres and Mosquitto keep their
   volumes; their data is already owned by the users they now start as.
3. Restart the dashboard and worker straight away: until they load the new
   `REDIS_URL` they cannot reach Redis, and login fails closed meanwhile.
4. The worker seals alert-channel Telegram bot tokens still stored in clear
   when it starts; `pnpm secrets:seal` does the same on demand and reports
   what is left.

Enrollment no longer stores the device's MQTT password anywhere before the
agent claims its token (it used to sit in Redis for up to 24 hours); a token
issued by an older release still enrolls, with a fresh password. Until
you do, scripts still find the admin credential in `.env`, with a warning. The interactive terminal, for example, needs the
`pty` topic ACLs and does not work until the seed has run; live log views
likewise need the `logs` topic ACLs.

## Production notes

The default setup is a **development** one. Before exposing it:

- **Replace the self-signed CA.** Use an ACME certificate for the broker
  (DNS-01; HTTP-01 is awkward alongside a broker) and point `certfile` at
  `fullchain.pem`, not the leaf. Reload with `docker kill -s HUP
  zenstier-mosquitto` from a certbot deploy hook.
- **Terminate TLS in front of the dashboard.** `proxy.ts` only sends HSTS and
  `upgrade-insecure-requests` when the request actually arrives over HTTPS, so
  put it behind a reverse proxy that sets `X-Forwarded-Proto`. Set
  `TRUSTED_PROXIES` for it and keep port 3020 closed to everyone else, or
  client addresses (audit rows, rate limits, IP restrictions) cannot be
  trusted; see "Restricting access by IP address".
- **Exclude `/api/events` from proxy buffering and compression** — it is an SSE
  stream. nginx: `proxy_buffering off;` and leave `gzip` off for that location.
  The app already sends `X-Accel-Buffering: no` and disables Next's compression.
- **Rotate the secrets** `bootstrap.sh` generated if the host was ever shared,
  with `./scripts/bootstrap.sh --reset-env` followed by `pnpm dynsec:seed`.
  `--reset-env` leaves `.env.broker` alone: an initialised broker keeps the
  admin password it first booted with (change it with dynsec
  `setClientPassword`, then edit `.env.broker`).
- **Keep the broker admin out of the app.** `.env.broker` holds the
  dynamic-security admin, which is full control of the broker. Only
  `dynsec:seed`, `dynsec:verify`, `logs:verify` and the broker container read
  it; the dashboard and worker never need it. Keep it root-owned and `0600`,
  and run the dashboard and worker as an unprivileged user that cannot read
  it.
- **Keep the CA key offline** (see "Certificates and the CA key") and bind the
  broker to a LAN or VPN address with `DOCKER-USER` rules (see "Ports").
- **Deleting a device revokes its broker credential first.** If the broker
  refuses, the delete is refused too, so a deleted device can never keep a
  working credential. Credentials that end up orphaned anyway (a restore, a
  manual SQL fix) are removed by the worker on its second consecutive
  10-minute sweep; it refuses to remove anything when the database knows no
  device credentials at all, or when the orphans are more than a quarter of
  the broker's (and more than ten), which looks like a wrong `DATABASE_URL`.
  Those cases are logged; `pnpm dynsec:reconcile [--fix]` handles them by
  hand. Several databases sharing one broker (as in development) see each
  other's credentials as orphans: keep that to short-lived test runs.
- **Back up Postgres.** It holds the audit trail, which is the point of the
  product.
- **Leave `ALLOW_PUBLIC_REGISTRATION=false`.** Create the first account with
  `pnpm user:create`; everyone after that arrives by invite.
- **Treat role command allowlists as a convenience, not a sandbox.** They
  match command text. Any wildcard argument to a tool that can start another
  program or write a file (`find *`, `tar *`, `apt-get *`, `vim *`, `less *`,
  `awk *`, `env *`, `cp *`, `curl *`, an interpreter, or a wildcard in the
  command name such as `bash*`) gives that role a root shell; see GTFOBins.
  **Team → Roles** warns about such entries as you type and lists the ones
  you saved anyway in the audit row. Prefer exact commands
  (`systemctl status nginx`, `find /var/log -name syslog`), and hold anything
  broader for approval.
- **Turn on 2FA** for every account that can run commands. After the broker
  ACLs and RBAC, a password is the weakest remaining link.
- **File transfers** are staged in `FILE_STORAGE_DIR` (default
  `./data/transfers`, mode 0700) and deleted after
  `FILE_TRANSFER_RETENTION_HOURS`. The per-file limit is
  `FILE_TRANSFER_MAX_MB`. Raise your reverse proxy's body limit to match
  (nginx `client_max_body_size`) for `/api/v1/transfers` and
  `/api/v1/agent/transfers/`.
- **Terminal transcripts** (screen output only, never keystrokes) are kept up
  to `TERMINAL_TRANSCRIPT_MAX_KB` per session. Reading them needs
  `terminal:read_transcripts` (Owner and Admin by default; upgrading moves it
  off `audit:read`, so Operator, Viewer and custom roles lose it until it is
  granted). Exclude `/api/terminal/*/stream`
  from buffering as for `/api/events`.
- **Tune retention** with `METRICS_RAW_RETENTION_HOURS` (default 48) and
  `METRICS_HOURLY_RETENTION_DAYS` (default 90) to taste.

## Troubleshooting

**Agents connect then immediately drop.** Their credential was revoked, or a
second agent is using the same device id. Check `docker compose logs mosquitto`
for `not authorised`.

**Dashboard loads but shows no live updates.** The MQTT worker is a separate
process — make sure `pnpm start:all` (not just `next start`) is running, and
that Redis is reachable.

**Commands stay "queued" forever.** The device is offline, or the worker is
down. `pnpm dynsec:verify` confirms the broker path independently.

**Browser forces HTTPS on a plain-HTTP LAN address.** An old HSTS entry.
Clear it at `chrome://net-internals/#hsts`.
