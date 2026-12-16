#!/bin/sh
# Prints the SPKI pin of a certificate: base64 SHA-256 of its DER
# SubjectPublicKeyInfo, the value AGENT_TLS_*_PINS and `zenstier enroll
# --server-pin` take (and curl's --pinnedpubkey sha256//<pin>).
#
#   pnpm tls:pin infra/mosquitto/certs/server.crt
#   pnpm tls:pin --key next.key        # pin of a key not yet in a certificate
#   pnpm tls:pin --host zenstier.example.com:443
set -eu

die() { echo "error: $*" >&2; exit 1; }
command -v openssl >/dev/null || die "openssl is required"

pin_from_pubkey() { openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A; echo; }

case "${1:-}" in
  --key)
    [ -n "${2:-}" ] || die "usage: $0 --key <private-or-public-key.pem>"
    if grep -q "PUBLIC KEY" "$2"; then
      pin_from_pubkey < "$2"
    else
      openssl pkey -in "$2" -pubout | pin_from_pubkey
    fi
    ;;
  --host)
    [ -n "${2:-}" ] || die "usage: $0 --host <host:port>"
    host="${2%:*}"
    # The leaf only; trust is not checked here, so compare it with the file.
    openssl s_client -connect "$2" -servername "$host" </dev/null 2>/dev/null \
      | openssl x509 -pubkey -noout | pin_from_pubkey
    ;;
  ""|-h|--help)
    echo "usage: $0 <cert.pem> | --key <key.pem> | --host <host:port>" >&2
    exit 2
    ;;
  *)
    [ -f "$1" ] || die "no such file: $1"
    openssl x509 -in "$1" -pubkey -noout | pin_from_pubkey
    ;;
esac
