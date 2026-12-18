#!/bin/sh
# Zenstier agent installer.
#
#   sudo ./install.sh --token-file /root/zenstier.token \
#       --server https://zenstier.example.com \
#       --server-pin <base64 SPKI pin> [--restricted]
#
# The enrollment token is read from --token-file FILE, from stdin with
# --token - (printf '%s\n' "$TOKEN" | sudo ./install.sh --token - ...), or from
# $ZENSTIER_ENROLL_TOKEN (sudo drops it unless --preserve-env=ZENSTIER_ENROLL_TOKEN).
# --token VALUE still works but puts the token where every local user can
# read it (ps) and into shell history and sudo's log. The token reaches
# `zenstier enroll` through its environment, never its argv.
#
# --server-pin (repeatable) pins the dashboard's TLS key for the download and
# the enrollment request: print it with `pnpm tls:pin <cert>` on the server.
# Without one, pass --insecure-no-pin; plain http:// needs --insecure-http.
#
# The binary is checked against SHA256SUMS, and SHA256SUMS against a detached
# ed25519 signature made with the release key embedded below (written by
# `pnpm agent:release sign`). Anything missing or wrong stops the install;
# --insecure-skip-signature skips the signature check (labs only). The check
# is only as good as the copy of this script you run: fetch it pinned, or
# compare it with the one from your release.
#
# --restricted installs the monitoring-only profile: zenstier-restricted.service
# and an allow list with shell commands, terminals and file transfers off.
#
# Wrapped in main() so a truncated download cannot execute a partial script.
set -eu

# The release public key (ed25519, PEM). Replaced by `pnpm agent:release sign`.
RELEASE_PUBKEY_PEM='@@RELEASE_PUBKEY_PEM@@'

BIN_DIR=/usr/local/bin
CONF_DIR=/etc/zenstier
STATE_DIR=/var/lib/zenstier
UNIT=/etc/systemd/system/zenstier.service

die() { echo "error: $*" >&2; exit 1; }

# verify_signature FILE SIGFILE: ed25519 over FILE with the embedded key.
# Needs OpenSSL 3 (pkeyutl -rawin); 1.1 cannot verify ed25519 this way.
verify_signature() {
  case "$RELEASE_PUBKEY_PEM" in
    *"BEGIN PUBLIC KEY"*) ;;
    *) die "this install.sh has no release key embedded; use the one \`pnpm agent:release sign\` wrote (or --insecure-skip-signature)" ;;
  esac
  command -v openssl >/dev/null 2>&1 || die "openssl is required to verify the release signature"
  OSSL_VER="$(openssl version 2>/dev/null | awk '{print $2}')"
  case "$OSSL_VER" in
    3.*|[4-9].*) ;;
    *) die "OpenSSL >= 3.0 is required to verify the release signature (found ${OSSL_VER:-none}); install it, or verify by hand and pass --insecure-skip-signature" ;;
  esac
  printf '%s\n' "$RELEASE_PUBKEY_PEM" > "$TMP/release.pub"
  openssl base64 -d -A -in "$2" -out "$TMP/sig.bin" 2>/dev/null || die "malformed signature file"
  openssl pkeyutl -verify -pubin -inkey "$TMP/release.pub" -rawin \
      -in "$1" -sigfile "$TMP/sig.bin" >/dev/null 2>&1 \
    || die "SHA256SUMS signature does not verify against the release key: refusing to install"
}

main() {
  TOKEN=""; TOKEN_ARG=""; TOKEN_FILE=""; SERVER=""; SOURCE=""; VERSION="latest"; PINS=""
  RESTRICTED=0; SKIP_SIG=0; ENROLL_FLAGS=""

  while [ $# -gt 0 ]; do
    case "$1" in
      --token)   TOKEN_ARG="$2"; shift 2 ;;
      --token-file) TOKEN_FILE="$2"; shift 2 ;;
      --server)  SERVER="$2"; shift 2 ;;
      --source)  SOURCE="$2"; shift 2 ;;
      --version) VERSION="$2"; shift 2 ;;
      --server-pin) PINS="$PINS $2"; shift 2 ;;
      --restricted) RESTRICTED=1; ENROLL_FLAGS="$ENROLL_FLAGS --restricted"; shift ;;
      --insecure-http) ENROLL_FLAGS="$ENROLL_FLAGS --insecure-http"; shift ;;
      --insecure-no-pin) ENROLL_FLAGS="$ENROLL_FLAGS --insecure-no-pin"; shift ;;
      --insecure-skip-signature) SKIP_SIG=1; shift ;;
      *) die "unknown argument: $1" ;;
    esac
  done

  [ "$(id -u)" = "0" ] || die "must run as root"
  if [ -n "$TOKEN_ARG" ] && [ -n "$TOKEN_FILE" ]; then
    die "give the token once: --token or --token-file, not both"
  elif [ -n "$TOKEN_FILE" ]; then
    [ -f "$TOKEN_FILE" ] || die "--token-file: $TOKEN_FILE is not a file"
    IFS= read -r TOKEN < "$TOKEN_FILE" || [ -n "$TOKEN" ] || die "--token-file: $TOKEN_FILE is empty"
  elif [ "$TOKEN_ARG" = "-" ]; then
    IFS= read -r TOKEN || [ -n "$TOKEN" ] || die "--token -: no token on stdin"
  elif [ -n "$TOKEN_ARG" ]; then
    echo "warning: --token on the command line is visible to other users (ps) and kept in shell history; prefer --token-file or --token -" >&2
    TOKEN="$TOKEN_ARG"
  else
    TOKEN="${ZENSTIER_ENROLL_TOKEN:-}"
  fi
  # Trailing CR/whitespace from a pasted or Windows-edited file.
  TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"
  [ -n "$TOKEN" ]  || die "an enrollment token is required (--token-file FILE, --token - or \$ZENSTIER_ENROLL_TOKEN)"
  [ -n "$SERVER" ] || die "--server is required"
  [ -d /run/systemd/system ] || die "systemd is required"

  CURL_PIN=""; ENROLL_PINS=""
  if [ -n "$PINS" ]; then
    case "$SERVER" in https://*) ;; *) die "--server-pin needs an https:// --server" ;; esac
    for p in $PINS; do
      p="${p#sha256//}"; p="${p#sha256/}"
      case "$p" in ""|*[!A-Za-z0-9+/=]*) die "invalid --server-pin: $p" ;; esac
      CURL_PIN="${CURL_PIN:+$CURL_PIN;}sha256//$p"
      ENROLL_PINS="$ENROLL_PINS --server-pin $p"
    done
    CURL_PIN="--pinnedpubkey $CURL_PIN"
  fi

  case "$(uname -m)" in
    x86_64|amd64)  ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac

  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT

  echo "==> Installing zenstier ($ARCH)"
  if [ -n "$SOURCE" ]; then
    # Local file or directory, for air-gapped installs. A directory holding
    # SHA256SUMS and SHA256SUMS.sig is verified like a download.
    if [ -d "$SOURCE" ]; then
      cp "$SOURCE/zenstier-linux-$ARCH" "$TMP/zenstier-linux-$ARCH"
      [ -f "$SOURCE/SHA256SUMS" ] && cp "$SOURCE/SHA256SUMS" "$TMP/SHA256SUMS"
      [ -f "$SOURCE/SHA256SUMS.sig" ] && cp "$SOURCE/SHA256SUMS.sig" "$TMP/SHA256SUMS.sig"
    else
      cp "$SOURCE" "$TMP/zenstier-linux-$ARCH"
    fi
  else
    URL="$SERVER/downloads/$VERSION/zenstier-linux-$ARCH"
    echo "    downloading $URL"
    # shellcheck disable=SC2086 # CURL_PIN is two words or empty
    curl -fsSL --proto '=https,http' $CURL_PIN "$URL" -o "$TMP/zenstier-linux-$ARCH" || die "download failed"
    # shellcheck disable=SC2086
    curl -fsSL $CURL_PIN "$SERVER/downloads/$VERSION/SHA256SUMS" -o "$TMP/SHA256SUMS" 2>/dev/null || true
    # shellcheck disable=SC2086
    curl -fsSL $CURL_PIN "$SERVER/downloads/$VERSION/SHA256SUMS.sig" -o "$TMP/SHA256SUMS.sig" 2>/dev/null || true
  fi

  # An RMM installer is a high-value supply-chain target: SHA256SUMS comes
  # from the same place as the binary, so only its signature proves anything.
  if [ "$SKIP_SIG" = "1" ]; then
    echo "    WARNING: --insecure-skip-signature: the binary is NOT verified against the release key" >&2
  else
    [ -s "$TMP/SHA256SUMS" ] || die "no SHA256SUMS published for $VERSION; refusing to install an unverified binary"
    [ -s "$TMP/SHA256SUMS.sig" ] || die "no SHA256SUMS.sig published for $VERSION; refusing to install an unverified binary"
    verify_signature "$TMP/SHA256SUMS" "$TMP/SHA256SUMS.sig"
    echo "    release signature verified"
  fi
  if [ -s "$TMP/SHA256SUMS" ]; then
    ( cd "$TMP" && grep "  zenstier-linux-$ARCH\$" SHA256SUMS | sha256sum -c - >/dev/null ) \
      || die "checksum verification failed"
    echo "    checksum verified"
  fi
  mv "$TMP/zenstier-linux-$ARCH" "$TMP/zenstier"

  install -m 0755 -o root -g root "$TMP/zenstier" "$BIN_DIR/zenstier"
  install -d -m 0700 -o root -g root "$CONF_DIR"
  install -d -m 0750 -o root -g root "$STATE_DIR"

  # Enroll BEFORE enabling the service: a failed enrollment then leaves no
  # crash-looping daemon behind, only a binary.
  echo "==> Enrolling"
  # The token goes through the environment of this one command: an argument
  # would show in ps for as long as enrollment runs.
  # shellcheck disable=SC2086 # ENROLL_PINS / ENROLL_FLAGS are flag lists or empty
  ZENSTIER_ENROLL_TOKEN="$TOKEN" "$BIN_DIR/zenstier" enroll --server "$SERVER" --force $ENROLL_PINS $ENROLL_FLAGS \
    || die "enrollment failed"
  TOKEN=""; unset ZENSTIER_ENROLL_TOKEN 2>/dev/null || true

  echo "==> Installing systemd unit"
  if [ "$RESTRICTED" = "1" ]; then
    # agent/packaging/zenstier-restricted.service, under the usual unit name.
    cat > "$UNIT" <<'UNITEOF'
[Unit]
Description=Zenstier agent (restricted / monitoring-only)
Documentation=https://github.com/zenstier/zenstier
After=network-online.target
Wants=network-online.target

[Service]
# See zenstier.service for readiness and the watchdog.
Type=notify
NotifyAccess=main
WatchdogSec=90s
ExecStart=/usr/local/bin/zenstier run --config /etc/zenstier/config.yaml
User=root
Restart=always
RestartSec=5s
TimeoutStopSec=30s
KillMode=mixed
# Created before the sandbox is set up and kept writable under
# ProtectSystem=strict.
StateDirectory=zenstier
StateDirectoryMode=0750

LimitNOFILE=8192
TasksMax=256
MemoryMax=256M

# Hardened profile. The agent still runs as root, so the sandbox below is not
# what stops remote execution: that is the agent's own allow list in
# /etc/zenstier/config.yaml, which `enroll --restricted` (install.sh
# --restricted) writes with exec, pty and file_transfer off. The dashboard
# cannot change it. Anything the allow list still lets through runs under
# these restrictions, so package management, mounts, reboots, sudo and setuid
# binaries WILL FAIL. Use this only where the agent is not expected to
# perform administrative changes.
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
NoNewPrivileges=true
RestrictSUIDSGID=true
ProtectClock=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictRealtime=true
LockPersonality=true
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
# /usr/local/bin stays read-only, so remote self-update is refused under
# this profile (update by reinstalling). Adding /usr/local/bin here enables
# it; the rollback guard is started with systemd-run as its own transient
# unit, so it runs outside this sandbox.
ReadWritePaths=/etc/zenstier

StandardOutput=journal
StandardError=journal
SyslogIdentifier=zenstier

[Install]
WantedBy=multi-user.target
UNITEOF
  else
  cat > "$UNIT" <<'UNITEOF'
[Unit]
Description=Zenstier remote management agent
Documentation=https://github.com/zenstier/zenstier
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
# The agent sends READY=1 once it is set up (not once the broker answers, so
# a network outage cannot fail the start) and WATCHDOG=1 while its main
# loops are alive. A wedged agent is killed with SIGABRT, which dumps its
# goroutines to the journal, and restarted. An agent binary from before
# sd_notify support never notifies and would be killed at TimeoutStartSec:
# keep Type=exec for those.
Type=notify
NotifyAccess=main
WatchdogSec=90s
ExecStart=/usr/local/bin/zenstier run --config /etc/zenstier/config.yaml
User=root
Restart=always
RestartSec=5s
# Must exceed the agent's own 10s drain window for running commands.
TimeoutStopSec=30s
KillMode=mixed
KillSignal=SIGTERM
# Self-update probation and rollback state (/var/lib/zenstier/update). A
# crash-looping update hits StartLimitBurst above; the rollback guard runs
# `systemctl reset-failed` before restarting on the previous binary.
StateDirectory=zenstier
StateDirectoryMode=0750

# Resource guards. These turn a runaway command from "the server dies" into
# "the agent's cgroup dies and systemd restarts it".
LimitNOFILE=8192
TasksMax=512
MemoryMax=512M
OOMScoreAdjust=-500

# Deliberately NOT sandboxed.
#
# systemd sandboxing (ProtectSystem=strict, PrivateTmp, NoNewPrivileges,
# SystemCallFilter, ...) is inherited by every process the agent spawns. On a
# general-purpose management agent that breaks the operations the product
# exists to perform: ProtectSystem=strict makes `apt install` fail, PrivateTmp
# hides files the admin expects in /tmp, NoNewPrivileges breaks sudo/su and
# every setuid binary, and SystemCallFilter=@system-service blocks mount,
# reboot and modprobe.
#
# It also provides little real defence: an attacker who can run commands here
# is already root and can escape with `systemd-run --scope`. Security comes
# from token-gated enrollment, per-device broker credentials with pattern
# ACLs, verified TLS, the 0600 config, and the server-side audit log.
#
# For monitoring-only deployments use zenstier-restricted.service instead.
ProtectClock=true

StandardOutput=journal
StandardError=journal
SyslogIdentifier=zenstier

[Install]
WantedBy=multi-user.target
UNITEOF
  fi
  # An older binary (--version) cannot notify systemd; Type=notify would
  # kill it at the start timeout.
  if ! "$BIN_DIR/zenstier" help 2>&1 | grep -q update-guard; then
    sed -i -e 's/^Type=notify$/Type=exec/' -e '/^NotifyAccess=/d' -e '/^WatchdogSec=/d' "$UNIT"
  fi
  chmod 0644 "$UNIT"
  systemctl daemon-reload
  systemctl enable --now zenstier

  sleep 2
  if systemctl is-active --quiet zenstier; then
    echo "✓ zenstier is running"
    "$BIN_DIR/zenstier" status
  else
    echo "✗ zenstier failed to start. Logs:" >&2
    journalctl -u zenstier -n 30 --no-pager >&2
    exit 1
  fi
}

main "$@"
