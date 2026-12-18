#!/usr/bin/env bash
#
# Zenstier one-shot setup.
#
#   ./scripts/bootstrap.sh                 # full setup
#   ./scripts/bootstrap.sh --reset-env     # regenerate .env (rotates secrets)
#
# Idempotent: safe to re-run. An existing .env is reused so secrets stay put.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$PWD"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

RESET_ENV=0
for arg in "$@"; do
  case "$arg" in
    --reset-env) RESET_ENV=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) die "unknown argument: $arg" ;;
  esac
done

# ── 1. Prerequisites ────────────────────────────────────────────────────────
bold "==> Checking prerequisites"
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required but not installed"; }
need docker
need openssl
need node
docker compose version >/dev/null 2>&1 || die "docker compose v2 is required"
docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable"

NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge 20 ] || die "Node.js >= 20.9 is required (found $(node -v))"

if ! command -v pnpm >/dev/null 2>&1; then
  warn "pnpm not found — enabling it via corepack"
  corepack enable >/dev/null 2>&1 || die "install pnpm: npm i -g pnpm"
fi
ok "docker, openssl, node $(node -v), pnpm $(pnpm -v)"

# ── 2. Environment ──────────────────────────────────────────────────────────
bold "==> Environment"
gen() { openssl rand -base64 "${1:-24}" | tr -d '/+=\n' | cut -c1-"${2:-32}"; }

# Prefer a routable address so agents on other machines can reach the broker.
# shellcheck source=lib/lan-ip.sh
source "${ROOT}/scripts/lib/lan-ip.sh"
LAN_IP="${ZENSTIER_LAN_IP:-$(detect_lan_ip)}"
LAN_IP="${LAN_IP:-localhost}"
# ZENSTIER_LAN_IP may list several names for the certificate; agents dial the
# first one.
AGENT_HOST="${LAN_IP%%,*}"
AGENT_HOST="${AGENT_HOST// /}"

# The host address the broker's port is published on, besides loopback.
# Docker-published ports bypass UFW, so this is the broker's real exposure.
default_bind_ip() {
  local a addrs
  IFS=',' read -ra addrs <<< "$LAN_IP"
  for a in "${addrs[@]}"; do
    a="${a// /}"
    if is_ipv4 "$a"; then printf '%s' "$a"; return; fi
  done
  a="$(detect_lan_ip)"
  printf '%s' "${a:-127.0.0.1}"
}
BIND_IP="${BROKER_BIND_IP:-$(default_bind_ip)}"

warn_public() {
  # $1: address, $2: what it is used for
  if [ "$1" = "0.0.0.0" ]; then
    warn "$2 is 0.0.0.0: the broker listens on EVERY interface, and UFW does not filter it."
    warn "  Use a LAN or VPN address, or add DOCKER-USER rules (INSTALL.md, Ports)."
  elif is_ipv4 "$1" && ! is_private_ip "$1"; then
    warn "$2 ${1} is a PUBLIC address: the broker would be reachable from the internet."
    warn "  Prefer a VPN or LAN address, e.g. ZENSTIER_LAN_IP=10.8.0.1 ./scripts/bootstrap.sh"
    warn "  (INSTALL.md, Reachability), or filter it with DOCKER-USER rules (INSTALL.md, Ports)."
  fi
}

# Rewrites .env through a 0600 temp file. $1 is an awk program run with
# KEY and VAL set; it prints the new contents.
env_edit() {
  local tmp
  tmp="$(mktemp .env.XXXXXX)"
  chmod 600 "$tmp"
  KEY="$2" VAL="${3:-}" awk "$1" .env > "$tmp" && mv "$tmp" .env
}
env_get() { sed -n "s/^$1=//p" .env | tail -1 | sed 's/^"\(.*\)"$/\1/'; }
# Drops every line that starts with $1.
# shellcheck disable=SC2016 # awk program, not shell
env_drop() { env_edit 'index($0, ENVIRON["KEY"]) != 1' "$1"; }

if [ -f .env ] && [ "$RESET_ENV" = "0" ]; then
  ok ".env already exists — keeping current secrets (--reset-env to rotate)"
  AGENT_HOST="$(env_get AGENT_MQTT_HOST)"
  ok "agent address: ${AGENT_HOST:-unset} (AGENT_MQTT_HOST in .env)"
  # Older .env files published the broker on 0.0.0.0. Bind it where its
  # agents already dial (AGENT_MQTT_HOST), so they keep connecting.
  if ! grep -q '^BROKER_BIND_IP=' .env; then
    if [ -z "${BROKER_BIND_IP:-}" ] && is_ipv4 "$AGENT_HOST"; then
      BIND_IP="$AGENT_HOST"
    fi
    printf '\n# Host address the broker port is published on, besides 127.0.0.1.\nBROKER_BIND_IP=%s\n' "$BIND_IP" >> .env
    ok "added BROKER_BIND_IP=${BIND_IP} to .env (broker was on 0.0.0.0; recreate it: docker compose up -d mosquitto)"
  else
    BIND_IP="$(env_get BROKER_BIND_IP)"
    BIND_IP="${BIND_IP:-127.0.0.1}"
  fi
else
  [ -f .env ] && cp -p .env ".env.backup.$(date +%s)" && warn "existing .env backed up"
  if [ -n "${ZENSTIER_LAN_IP:-}" ]; then
    ok "agent address: ${AGENT_HOST} (from ZENSTIER_LAN_IP)"
  else
    ok "agent address: ${AGENT_HOST} (detected: source of the default route; set ZENSTIER_LAN_IP to choose)"
  fi
  PG_PASS="$(gen 24 32)"
  REDIS_PASS="$(gen 24 32)"
  (umask 077; cat > .env <<ENVEOF
POSTGRES_USER=zenstier
POSTGRES_PASSWORD=${PG_PASS}
POSTGRES_DB=zenstier
DATABASE_URL="postgresql://zenstier:${PG_PASS}@localhost:5480/zenstier?schema=public"

AUTH_SECRET=$(openssl rand -base64 32)
AUTH_TRUST_HOST=true
# Required by "pnpm start" (production): the URL users open, e.g. your proxy.
#AUTH_URL=https://zenstier.example.com
# "pnpm start" listens on 127.0.0.1:3020 unless told otherwise.
#ZENSTIER_WEB_HOST=127.0.0.1

MQTT_URL=mqtts://localhost:8883
MQTT_CA_FILE=./infra/certs/ca.crt
MQTT_BACKEND_USERNAME=zenstier-server
MQTT_BACKEND_PASSWORD=$(gen 24 32)
MQTT_PROVISIONER_USERNAME=zenstier-provisioner
MQTT_PROVISIONER_PASSWORD=$(gen 24 32)
# The broker admin is in .env.broker, which the dashboard and worker never load.

# Host address the broker port is published on, besides 127.0.0.1.
BROKER_BIND_IP=${BIND_IP}

# The Redis container's requirepass; REDIS_URL carries the same password.
REDIS_PASSWORD=${REDIS_PASS}
REDIS_URL=redis://:${REDIS_PASS}@localhost:6385

AGENT_MQTT_HOST=${AGENT_HOST}
AGENT_MQTT_PORT=8883

COMMAND_RATE_LIMIT_PER_MINUTE=30
ENVEOF
  )
  chmod 600 .env
  ok "generated .env with fresh secrets (0600), agents will dial ${AGENT_HOST}:8883"
fi
# Redis has a password since this release. Older .env files get one here and
# REDIS_URL is rewritten to carry it; the container must then be recreated
# and the dashboard and worker restarted, in that order or close together.
if ! grep -q '^REDIS_PASSWORD=.' .env; then
  CURRENT_REDIS_URL="$(env_get REDIS_URL)"
  CURRENT_REDIS_URL="${CURRENT_REDIS_URL:-redis://localhost:6385}"
  case "$CURRENT_REDIS_URL" in
    redis://*@*|rediss://*@*)
      # Credentials already in the URL: the server must use that password.
      REDIS_PASS="$(printf '%s' "$CURRENT_REDIS_URL" | sed -E 's#^rediss?://[^:@/]*:([^@]*)@.*#\1#')"
      ;;
    *)
      REDIS_PASS="$(gen 24 32)"
      NEW_REDIS_URL="$(printf '%s' "$CURRENT_REDIS_URL" | sed -E "s#^(rediss?://)#\1:${REDIS_PASS}@#")"
      env_drop REDIS_URL=
      printf 'REDIS_URL=%s\n' "$NEW_REDIS_URL" >> .env
      ;;
  esac
  env_drop REDIS_PASSWORD=
  printf "# The Redis container's requirepass; REDIS_URL carries the same password.\nREDIS_PASSWORD=%s\n" "$REDIS_PASS" >> .env
  ok "added REDIS_PASSWORD to .env and the password to REDIS_URL"
  warn "  recreate Redis (docker compose up -d redis), then restart the dashboard and worker"
fi

if [ "$BIND_IP" = "127.0.0.1" ]; then
  warn "broker published on 127.0.0.1:8883 only: remote agents cannot reach it (set BROKER_BIND_IP in .env)"
else
  ok "broker published on 127.0.0.1:8883 and ${BIND_IP}:8883 (BROKER_BIND_IP)"
fi
warn_public "$AGENT_HOST" "agent address"
[ "$BIND_IP" != "$AGENT_HOST" ] && warn_public "$BIND_IP" "BROKER_BIND_IP"

# The broker's dynamic-security admin: full control of the broker, needed only
# by dynsec:seed and the verify scripts. It lives in .env.broker (0600), which
# Next.js does not auto-load. Never rotated by --reset-env: an initialised
# broker keeps the admin password it was first booted with.
ENV_ADMIN_USER="$(env_get MQTT_ADMIN_USERNAME)"
ENV_ADMIN_PASS="$(env_get MQTT_ADMIN_PASSWORD)"
if [ ! -f .env.broker ]; then
  ADMIN_USER="${ENV_ADMIN_USER:-admin}"
  ADMIN_PASS="${ENV_ADMIN_PASS:-$(gen 24 32)}"
  tmp="$(mktemp .env.broker.XXXXXX)"
  chmod 600 "$tmp"
  cat > "$tmp" <<BROKEREOF
# Mosquitto dynamic-security admin: full control of the broker. Root-only
# (0600). Read by pnpm dynsec:seed, dynsec:verify, logs:verify and by the broker
# container; never by the dashboard or the worker. See INSTALL.md.
MQTT_ADMIN_USERNAME=${ADMIN_USER}
MQTT_ADMIN_PASSWORD=${ADMIN_PASS}
# Read by the broker on its FIRST boot only (no dynamic-security.json yet).
# Keep it equal to MQTT_ADMIN_PASSWORD.
MOSQUITTO_DYNSEC_PASSWORD=${ADMIN_PASS}
BROKEREOF
  mv "$tmp" .env.broker
  if [ -n "$ENV_ADMIN_PASS" ]; then
    ok "moved the broker admin credential from .env to .env.broker (0600)"
  else
    ok "generated .env.broker with the broker admin credential (0600)"
  fi
else
  chmod 600 .env.broker
  ok ".env.broker already exists — keeping the broker admin credential"
fi
if [ -n "$ENV_ADMIN_USER$ENV_ADMIN_PASS" ]; then
  BROKER_PASS="$(sed -n 's/^MQTT_ADMIN_PASSWORD=//p' .env.broker | tail -1)"
  if [ -z "$ENV_ADMIN_PASS" ] || [ "$ENV_ADMIN_PASS" = "$BROKER_PASS" ]; then
    env_drop MQTT_ADMIN_USERNAME=
    env_drop MQTT_ADMIN_PASSWORD=
    env_drop "# Mosquitto's dynamic-security admin, created on the broker's first boot."
    ok "removed MQTT_ADMIN_* from .env (restart the dashboard and worker to drop it from memory)"
  else
    warn ".env and .env.broker hold different MQTT_ADMIN_PASSWORD values; left both."
    warn "  Keep the one the broker accepts in .env.broker and delete MQTT_ADMIN_* from .env."
  fi
fi

# ── 3. Dependencies ─────────────────────────────────────────────────────────
bold "==> Installing dependencies"
pnpm install --silent
ok "node modules installed"

# ── 4. TLS ──────────────────────────────────────────────────────────────────
bold "==> TLS certificates"
if [ -f infra/mosquitto/certs/server.crt ]; then
  # Moves a CA key left in the broker's mounted directory by older releases.
  CERT_OUT="$(./infra/certs/gen-dev-ca.sh 2>&1)" || die "$CERT_OUT"
  grep '^==> Moved' <<< "$CERT_OUT" | sed 's/^==> /  /' || true
  ok "certificates already present"
else
  ZENSTIER_LAN_IP="$LAN_IP" ./infra/certs/gen-dev-ca.sh >/dev/null
  ok "development CA + broker certificate generated (SAN includes ${LAN_IP})"
fi
ok "CA private key: infra/certs/private/ca.key (not mounted into the broker; keep it offline in production)"
if grep -q '^MQTT_CA_FILE=.*infra/mosquitto/certs/ca\.crt' .env; then
  # shellcheck disable=SC2016 # awk program, not shell
  env_edit 'index($0, ENVIRON["KEY"] "=") == 1 { print ENVIRON["KEY"] "=" ENVIRON["VAL"]; next } { print }' \
    MQTT_CA_FILE ./infra/certs/ca.crt
  ok "MQTT_CA_FILE now points at infra/certs/ca.crt"
fi
BROKER_PIN="$(sh scripts/tls-pin.sh infra/mosquitto/certs/server.crt 2>/dev/null || true)"
[ -n "$BROKER_PIN" ] && ok "broker key pin: ${BROKER_PIN} (optional: AGENT_TLS_BROKER_PINS, see INSTALL.md)"

# ── 4b. Command signing ─────────────────────────────────────────────────────
# Agents run nothing this key did not sign. Its certificate is signed by the
# release key the agents are built with (agent/keys/agent-release.pub). On a
# fresh install both are generated here; in production keep the release key
# OFFLINE afterwards (it can push code to every host) and issue later
# certificates on the machine that holds it. See INSTALL.md.
bold "==> Command signing"
RELEASE_KEY="${ZENSTIER_RELEASE_KEY:-$HOME/.zenstier/agent-release.key}"
SIGNING_KEY=infra/keys/command-signing.key
SIGNING_CERT=infra/keys/command-signing.cert.json
if [ ! -f agent/keys/agent-release.pub ]; then
  if [ -f "$RELEASE_KEY" ]; then
    mkdir -p agent/keys
    node -e 'const c=require("crypto"),fs=require("fs");const d=c.createPublicKey(c.createPrivateKey(fs.readFileSync(process.argv[1]))).export({format:"der",type:"spki"});fs.writeFileSync(process.argv[2],d.subarray(d.length-32).toString("base64")+"\n")' "$RELEASE_KEY" agent/keys/agent-release.pub
    ok "release public key derived from ${RELEASE_KEY}"
  else
    pnpm -s agent:release keygen --out "$RELEASE_KEY" >/dev/null
    warn "generated a release key at ${RELEASE_KEY}: back it up and move it offline"
  fi
fi
if [ ! -f "$SIGNING_KEY" ]; then
  pnpm -s agent:release signing-keygen --out "$SIGNING_KEY" >/dev/null
  ok "command-signing key generated (${SIGNING_KEY}, 0600)"
fi
if [ ! -f "$SIGNING_CERT" ]; then
  if [ -f "$RELEASE_KEY" ]; then
    pnpm -s agent:release cert --key "$RELEASE_KEY" --signing-key "$SIGNING_KEY" --serial 1 --out "$SIGNING_CERT" >/dev/null
    ok "command-signing certificate issued (${SIGNING_CERT})"
  else
    warn "no release key at ${RELEASE_KEY}: issue ${SIGNING_CERT} where it is kept (pnpm agent:release cert, see INSTALL.md)"
  fi
fi
set_env() {
  if grep -q "^$1=." .env; then return; fi
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else printf '%s=%s\n' "$1" "$2" >> .env; fi
}
if [ -f "$SIGNING_CERT" ]; then
  set_env COMMAND_SIGNING_KEY_FILE "$SIGNING_KEY"
  set_env COMMAND_SIGNING_CERT_FILE "$SIGNING_CERT"
  ok "COMMAND_SIGNING_KEY_FILE / COMMAND_SIGNING_CERT_FILE set in .env"
fi

# ── 5. Infrastructure ───────────────────────────────────────────────────────
bold "==> Starting Postgres, Redis and Mosquitto"
# --build: the broker image adds the zenstier-ip-policy plugin
# (infra/mosquitto/Dockerfile); cached after the first run.
docker compose up -d --build >/dev/null
printf '  waiting for health'
for _ in $(seq 1 60); do
  UNHEALTHY="$(docker compose ps --format '{{.Health}}' 2>/dev/null | grep -cv '^healthy$' || true)"
  [ "${UNHEALTHY:-1}" = "0" ] && break
  printf '.'; sleep 2
done
echo
docker compose ps --format '  {{.Name}}  {{.Status}}'

# ── 6. Database ─────────────────────────────────────────────────────────────
bold "==> Database"
pnpm exec prisma migrate deploy 2>&1 | grep -E 'migration|applied|up to date' | tail -3 || true
pnpm exec prisma generate >/dev/null
ok "schema applied and client generated"

# ── 7. Broker roles ─────────────────────────────────────────────────────────
bold "==> Seeding broker roles and service accounts"
pnpm dynsec:seed 2>&1 | grep -E '^\s+[+=]|seeded' | tail -8
ok "dynamic security configured"

# ── 8. First account ────────────────────────────────────────────────────────
bold "==> Dashboard account"
if [ -n "${ZENSTIER_ADMIN_EMAIL:-}" ] && [ -n "${ZENSTIER_ADMIN_PASSWORD:-}" ]; then
  pnpm user:create "$ZENSTIER_ADMIN_EMAIL" "$ZENSTIER_ADMIN_PASSWORD" "${ZENSTIER_ADMIN_NAME:-Admin}" 2>&1 | tail -1
else
  warn "no ZENSTIER_ADMIN_EMAIL/PASSWORD set — register at /register instead"
fi

cat <<DONE

$(bold "Zenstier is ready.")

  Start it:      pnpm start:all          (dashboard + MQTT worker; set AUTH_URL first)
  Or in dev:     pnpm dev

  Dashboard:     http://127.0.0.1:3020 with pnpm start (ZENSTIER_WEB_HOST to change;
                 a TLS reverse proxy in front is the intended setup)
                 http://${AGENT_HOST}:3020 with pnpm dev
  Create an account at /register, then add a device under Devices.

  Build agents:  pnpm agent:build         -> agent/dist/zenstier-linux-{amd64,arm64}
  Verify setup:  pnpm dynsec:verify       (broker isolation + revocation)
                 pnpm rbac:verify         (permission escalation)
                 pnpm deviceip:verify     (device source-address restrictions)

  Secrets live in .env and .env.broker (mode 0600) and are never committed.
DONE
