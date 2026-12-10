#!/usr/bin/env bash
# Generates a development CA and a Mosquitto server certificate.
# Production uses real ACME certificates instead — see docs/security.md.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CERT_DIR="${REPO_ROOT}/infra/mosquitto/certs"
source "${REPO_ROOT}/scripts/lib/lan-ip.sh"
LAN_IP="${ZENSTIER_LAN_IP:-$(detect_lan_ip)}"

mkdir -p "$CERT_DIR"
cd "$CERT_DIR"

# Renewing the server certificate must not touch the CA.
#
# A LAN address can change under DHCP, which invalidates the SAN list and
# breaks every agent's TLS handshake. Re-signing against the existing CA fixes
# that with a broker restart; regenerating the CA would instead invalidate the
# trust anchor every deployed agent pinned, forcing a re-enrolment of the whole
# fleet to recover from a new DHCP lease.
RENEW_SERVER="${RENEW_SERVER:-0}"

if [[ -f server.crt && "${FORCE:-0}" != "1" && "$RENEW_SERVER" != "1" ]]; then
  echo "Certificates already exist in $CERT_DIR."
  echo "  RENEW_SERVER=1  re-sign the server certificate (keeps the CA and every enrolled agent)"
  echo "  FORCE=1         regenerate everything, including the CA (re-enrols the fleet)"
  exit 0
fi

if [[ "$RENEW_SERVER" == "1" && "${FORCE:-0}" != "1" ]]; then
  if [[ ! -f ca.key || ! -f ca.crt ]]; then
    echo "RENEW_SERVER=1 needs an existing CA in $CERT_DIR" >&2
    exit 1
  fi
  echo "==> Reusing existing CA: $(openssl x509 -in ca.crt -noout -subject)"
else

echo "==> Generating root CA"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
chmod 600 ca.key

openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
  -subj "/C=ID/O=Zenstier/OU=Development/CN=Zenstier Dev Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out ca.crt

fi

echo "==> Generating server key + CSR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
chmod 600 server.key

openssl req -new -key server.key \
  -subj "/C=ID/O=Zenstier/OU=Development/CN=mqtt.zenstier.local" \
  -out server.csr

# Go ignores the certificate CN entirely (since 1.15) — SANs are mandatory.
SANS="DNS:mqtt.zenstier.local,DNS:mosquitto,DNS:localhost,IP:127.0.0.1"

# ZENSTIER_LAN_IP accepts a comma-separated list, because one host is often
# reachable at several addresses at once — a LAN lease plus a VPN or overlay
# (ZeroTier, Tailscale) address. Agents dial whichever one they can route to,
# and a certificate naming only one of them fails the handshake for the rest.
IFS=',' read -ra ADDRS <<< "$LAN_IP"
for addr in "${ADDRS[@]}"; do
  addr="${addr// /}"
  [[ -z "$addr" ]] && continue
  # An address that is already in the list would make openssl reject the
  # extension as a duplicate.
  if [[ ",${SANS}," == *",IP:${addr},"* || ",${SANS}," == *",DNS:${addr},"* ]]; then
    continue
  fi
  if [[ "$addr" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    SANS="${SANS},IP:${addr}"
  else
    SANS="${SANS},DNS:${addr}"
  fi
done
echo "==> SANs: $SANS"

echo "==> Signing server certificate"
openssl x509 -req -in server.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 825 -sha256 -out server.crt \
  -extfile <(printf '%s\n' \
    "basicConstraints=critical,CA:FALSE" \
    "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" \
    "subjectKeyIdentifier=hash" \
    "authorityKeyIdentifier=keyid,issuer" \
    "subjectAltName=${SANS}")

rm -f server.csr

# The official image runs Mosquitto as uid/gid 1883.
chown 1883:1883 server.key server.crt ca.crt 2>/dev/null || true
chmod 640 server.key
chmod 644 server.crt ca.crt

echo "==> Verifying"
openssl verify -CAfile ca.crt server.crt
openssl x509 -in server.crt -noout -text | grep -A1 "Subject Alternative Name"
echo "==> Certificates written to $CERT_DIR"
