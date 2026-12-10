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
