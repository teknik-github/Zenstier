#!/usr/bin/env bash
# Spins up a containerised device enrolled against the local dashboard.
#
#   ./scripts/spawn-test-device.sh <device-name> [owner-email]
#
# The device enrolls over the dev dashboard's plain http (the entrypoint adds
# --insecure-http). ZENSTIER_SERVER overrides the URL (e.g. another port);
# ZENSTIER_ENROLL_FLAGS passes more enroll flags (--restricted, --server-pin).
# The agent refuses every command until the dashboard has a command-signing
# key (COMMAND_SIGNING_*; bootstrap.sh makes one) and the binary embeds the
# release key that certified it (agent/keys/agent-release.pub).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="${1:?usage: spawn-test-device.sh <device-name> [owner-email]}"
# Falls back to the env var, then to whichever account exists — so the script
# works on any install rather than only the one it was written on.
OWNER="${2:-${ZENSTIER_OWNER_EMAIL:-}}"
CONTAINER="zenstier-dev-${NAME}"

source "${REPO_ROOT}/scripts/lib/lan-ip.sh"
LAN_IP="${ZENSTIER_LAN_IP:-$(detect_lan_ip)}"
SERVER="${ZENSTIER_SERVER:-http://${LAN_IP}:3020}"

cd "$REPO_ROOT"

[ -f agent/keys/agent-release.pub ] || echo "warning: agent/keys/agent-release.pub is missing; the agent can only take its command key from enrollment" >&2

echo "==> building agent binary"
make -C agent build >/dev/null

echo "==> issuing enrollment token for ${NAME}${OWNER:+ (owner: ${OWNER})}"
TOKEN_JSON="$(pnpm exec tsx --conditions=react-server --tsconfig tsconfig.worker.json \
  scripts/e2e-token.ts "$OWNER" "$NAME" 2>/dev/null | tail -1)"
TOKEN="$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['plaintextToken'])" "$TOKEN_JSON")"

echo "==> building device image"
cp agent/dist/zenstier-linux-amd64 infra/test-devices/zenstier
docker build -q -t zenstier-test-device infra/test-devices >/dev/null
rm -f infra/test-devices/zenstier

echo "==> starting ${CONTAINER}"
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d \
  --name "$CONTAINER" \
  --hostname "$NAME" \
  --add-host "host.docker.internal:host-gateway" \
  -e ZENSTIER_TOKEN="$TOKEN" \
  -e ZENSTIER_SERVER="$SERVER" \
  -e ZENSTIER_ENROLL_FLAGS="${ZENSTIER_ENROLL_FLAGS:-}" \
  --restart unless-stopped \
  zenstier-test-device >/dev/null

echo "==> ${CONTAINER} started (server: ${SERVER})"
