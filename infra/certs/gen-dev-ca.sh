#!/usr/bin/env bash
# Generates a development CA and a Mosquitto server certificate.
#
# Layout (all gitignored):
#   infra/certs/private/ca.key     CA private key (0600, directory 0700)
#   infra/certs/ca.crt             CA certificate: MQTT_CA_FILE, delivered to
#                                  agents at enrollment
#   infra/mosquitto/certs/         server.crt + server.key only: the one
#                                  directory mounted into the broker
#
# The CA key never goes near the broker container. Anyone holding it can mint
# a broker certificate every enrolled agent trusts, so in production keep it
# offline once the server certificate is signed: move infra/certs/private/ to
# encrypted or removable storage and point ZENSTIER_CA_DIR at it when you need
# RENEW_SERVER=1.
#
# Re-running is safe. A checkout from before this layout, with ca.key in
# infra/mosquitto/certs/, is migrated by moving the files: the CA is never
# regenerated implicitly, since that would break every enrolled agent.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CERT_DIR="${REPO_ROOT}/infra/mosquitto/certs"
CA_DIR="${ZENSTIER_CA_DIR:-${REPO_ROOT}/infra/certs/private}"
CA_CERT="${REPO_ROOT}/infra/certs/ca.crt"
CA_KEY="${CA_DIR}/ca.key"
# shellcheck source=../../scripts/lib/lan-ip.sh
source "${REPO_ROOT}/scripts/lib/lan-ip.sh"
LAN_IP="${ZENSTIER_LAN_IP:-$(detect_lan_ip)}"
# A new CA's lifetime. Every agent must be re-enrolled when it expires.
CA_DAYS="${CA_DAYS:-1825}"

die() { echo "error: $*" >&2; exit 1; }

mkdir -p "$CERT_DIR"

# ── Migrate the old layout ──────────────────────────────────────────────────
# Moves one file, refusing to overwrite a different file at the destination.
migrate() {
  local from="$1" to="$2"
  [[ -f "$from" ]] || return 0
  if [[ -f "$to" ]]; then
    cmp -s "$from" "$to" ||
      die "$from and $to both exist and differ; keep the one your agents trust and delete the other"
    rm -f "$from"
  else
    mkdir -p "$(dirname "$to")"
    mv "$from" "$to"
  fi
  chown "$(id -u):$(id -g)" "$to" 2>/dev/null || true
  echo "==> Moved $from -> $to"
}
if [[ -f "${CERT_DIR}/ca.key" || -f "${CERT_DIR}/ca.crt" || -f "${CERT_DIR}/ca.srl" ]]; then
  mkdir -p "$CA_DIR"
  chmod 700 "$CA_DIR"
  migrate "${CERT_DIR}/ca.key" "$CA_KEY"
  migrate "${CERT_DIR}/ca.srl" "${CA_DIR}/ca.srl"
  migrate "${CERT_DIR}/ca.crt" "$CA_CERT"
  [[ -f "$CA_KEY" ]] && chmod 600 "$CA_KEY"
  [[ -f "$CA_CERT" ]] && chmod 644 "$CA_CERT"
  if grep -qs '^MQTT_CA_FILE=.*infra/mosquitto/certs/ca\.crt' "${REPO_ROOT}/.env"; then
    echo "!   .env still has MQTT_CA_FILE in infra/mosquitto/certs/: set MQTT_CA_FILE=./infra/certs/ca.crt" >&2
    echo "    (./scripts/bootstrap.sh does it for you), then restart the dashboard and worker" >&2
  fi
fi

# Renewing the server certificate must not touch the CA.
#
# A LAN address can change under DHCP, which invalidates the SAN list and
# breaks every agent's TLS handshake. Re-signing against the existing CA fixes
# that with a broker restart; regenerating the CA would instead invalidate the
# trust anchor every deployed agent pinned, forcing a re-enrolment of the whole
# fleet to recover from a new DHCP lease.
RENEW_SERVER="${RENEW_SERVER:-0}"

if [[ -f "${CERT_DIR}/server.crt" && "${FORCE:-0}" != "1" && "$RENEW_SERVER" != "1" ]]; then
  echo "Certificates already exist in $CERT_DIR."
  echo "  RENEW_SERVER=1  re-sign the server certificate (keeps the CA and every enrolled agent)"
  echo "  FORCE=1         regenerate everything, including the CA (re-enrols the fleet)"
  exit 0
fi

# Go ignores the certificate CN entirely (since 1.15) — SANs are mandatory.
SANS="DNS:mqtt.zenstier.local,DNS:mosquitto,DNS:localhost,IP:127.0.0.1"

# ZENSTIER_LAN_IP accepts a comma-separated list, because one host is often
# reachable at several addresses at once — a LAN lease plus a VPN or overlay
# (ZeroTier, Tailscale) address. Agents dial whichever one they can route to,
# and a certificate naming only one of them fails the handshake for the rest.
# Appends each entry of the comma-separated list $2 to the general-name list
# $1 (IP: or DNS:) and prints the result.
add_names() {
  local names="$1" addr
  IFS=',' read -ra ADDRS <<< "$2"
  for addr in "${ADDRS[@]}"; do
    addr="${addr// /}"
    [[ -z "$addr" ]] && continue
    # An address that is already in the list would make openssl reject the
    # extension as a duplicate.
    if [[ ",${names}," == *",IP:${addr},"* || ",${names}," == *",DNS:${addr},"* ]]; then
      continue
    fi
    if is_ipv4 "$addr"; then
      names="${names},IP:${addr}"
    else
      names="${names},DNS:${addr}"
    fi
  done
  printf '%s' "$names"
}
SANS="$(add_names "$SANS" "$LAN_IP")"

TMP="$(mktemp -d "${CERT_DIR}/.gen.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

if [[ "$RENEW_SERVER" == "1" && "${FORCE:-0}" != "1" ]]; then
  [[ -f "$CA_KEY" && -f "$CA_CERT" ]] ||
    die "RENEW_SERVER=1 needs the CA: $CA_KEY and $CA_CERT (set ZENSTIER_CA_DIR if the key is kept elsewhere)"
  echo "==> Reusing existing CA: $(openssl x509 -in "$CA_CERT" -noout -subject)"
else
  echo "==> Generating root CA (valid ${CA_DAYS} days)"
  mkdir -p "$CA_DIR"
  chmod 700 "$CA_DIR"

  # Name constraints: even if this CA ends up trusted somewhere else, it can
  # only vouch for the broker's own names and for private addresses. Names
  # you may add later (a DNS name, a public address) go in CA_EXTRA_NAMES now:
  # once the CA exists, a name outside its constraints means a new CA.
  # CA_NAME_CONSTRAINTS=0 leaves them out.
  CA_EXT=(
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0"
    -addext "keyUsage=critical,keyCertSign,cRLSign"
    -addext "subjectKeyIdentifier=hash"
  )
  if [[ "${CA_NAME_CONSTRAINTS:-1}" != "0" ]]; then
    NC="permitted;IP:127.0.0.0/255.0.0.0,permitted;IP:10.0.0.0/255.0.0.0"
    NC="${NC},permitted;IP:172.16.0.0/255.240.0.0,permitted;IP:192.168.0.0/255.255.0.0"
    NC="${NC},permitted;IP:100.64.0.0/255.192.0.0"
    IFS=',' read -ra NAMES <<< "$(add_names "$SANS" "${CA_EXTRA_NAMES:-}")"
    for n in "${NAMES[@]}"; do
      case "$n" in
        DNS:*) NC="${NC},permitted;${n}" ;;
        IP:*) is_private_ip "${n#IP:}" || NC="${NC},permitted;${n}/255.255.255.255" ;;
      esac
    done
    CA_EXT+=(-addext "nameConstraints=critical,${NC}")
  fi

  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$TMP/ca.key"
  chmod 600 "$TMP/ca.key"
  openssl req -x509 -new -nodes -key "$TMP/ca.key" -sha256 -days "$CA_DAYS" \
    -subj "/C=ID/O=Zenstier/OU=Development/CN=Zenstier Dev Root CA" \
    "${CA_EXT[@]}" \
    -out "$TMP/ca.crt"
  mv "$TMP/ca.key" "$CA_KEY"
  mv "$TMP/ca.crt" "$CA_CERT"
  chmod 644 "$CA_CERT"
  rm -f "${CA_DIR}/ca.srl"
fi

echo "==> Generating server key + CSR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$TMP/server.key"
chmod 600 "$TMP/server.key"

openssl req -new -key "$TMP/server.key" \
  -subj "/C=ID/O=Zenstier/OU=Development/CN=mqtt.zenstier.local" \
  -out "$TMP/server.csr"

echo "==> SANs: $SANS"

echo "==> Signing server certificate"
openssl x509 -req -in "$TMP/server.csr" \
  -CA "$CA_CERT" -CAkey "$CA_KEY" -CAserial "${CA_DIR}/ca.srl" -CAcreateserial \
  -days 825 -sha256 -out "$TMP/server.crt" \
  -extfile <(printf '%s\n' \
    "basicConstraints=critical,CA:FALSE" \
    "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" \
    "subjectKeyIdentifier=hash" \
    "authorityKeyIdentifier=keyid,issuer" \
    "subjectAltName=${SANS}")

# Verified before it replaces anything: a SAN outside the CA's name
# constraints fails here and leaves the working certificate in place.
echo "==> Verifying"
if ! openssl verify -CAfile "$CA_CERT" "$TMP/server.crt"; then
  openssl x509 -in "$CA_CERT" -noout -ext nameConstraints 2>/dev/null >&2 || true
  die "the new server certificate does not verify against the CA (a name outside its constraints?); nothing was replaced"
fi

# The official image runs Mosquitto as uid/gid 1883.
chown 1883:1883 "$TMP/server.key" "$TMP/server.crt" 2>/dev/null || true
chmod 640 "$TMP/server.key"
chmod 644 "$TMP/server.crt"
mv -f "$TMP/server.key" "${CERT_DIR}/server.key"
mv -f "$TMP/server.crt" "${CERT_DIR}/server.crt"

openssl x509 -in "${CERT_DIR}/server.crt" -noout -text | grep -A1 "Subject Alternative Name"
echo "==> Server certificate written to $CERT_DIR"
echo "==> CA certificate: $CA_CERT"
echo "==> CA private key: $CA_KEY  (keep it offline in production)"
