#!/usr/bin/env bash
# Shared LAN address detection.
#
# Sourced by bootstrap.sh, spawn-test-device.sh and gen-dev-ca.sh so all three
# agree on which address agents will dial and which one the broker certificate
# must cover. They disagreeing is not cosmetic: a certificate whose SAN lists a
# different address than the agents dial fails the TLS handshake outright.

# Picks the address the host actually reaches the network from.
#
# Taking the first entry of `ip addr` instead is unreliable: the list is not
# ordered by usefulness, so a VPN, overlay (ZeroTier, Tailscale) or container
# bridge that happens to sort first silently wins, and agents are handed an
# address no one on the LAN can route to.
detect_lan_ip() {
  local ip
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null |
    awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}')"
  if [[ -z "$ip" ]]; then
    # No default route (isolated host). Fall back to the first global address.
    ip="$(ip -4 -o addr show scope global 2>/dev/null |
      awk 'NR == 1 { split($4, a, "/"); print a[1] }')"
  fi
  printf '%s' "$ip"
}

# Succeeds when $1 is an address that is not reachable from the internet:
# loopback, RFC 1918, CGNAT (100.64.0.0/10, used by Tailscale and some VPNs),
# link-local, or an IPv6 ULA/link-local. A DNS name or a public address fails.
#
# On a server with a public interface, detect_lan_ip returns the public
# address (it is the source of the default route), and binding the broker or
# naming it in the certificate there puts the broker on the internet. The
# callers warn on that and recommend a VPN or LAN address via ZENSTIER_LAN_IP.
is_private_ip() {
  local ip="$1" a b
  case "$ip" in
    ::1 | [Ff][CcDd]*:* | [Ff][Ee][89AaBb]*:*) return 0 ;;
    *:*) return 1 ;;
  esac
  [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
  a="${BASH_REMATCH[1]}"
  b="${BASH_REMATCH[2]}"
  ((a == 10 || a == 127)) && return 0
  ((a == 172 && b >= 16 && b <= 31)) && return 0
  ((a == 192 && b == 168)) && return 0
  ((a == 169 && b == 254)) && return 0
  ((a == 100 && b >= 64 && b <= 127)) && return 0
  return 1
}

# Succeeds when $1 is a dotted-quad IPv4 literal.
is_ipv4() {
  [[ "$1" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]
}
