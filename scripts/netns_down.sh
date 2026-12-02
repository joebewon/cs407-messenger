#!/usr/bin/env bash
# Remove everything netns_up.sh created: Eve's iptables rules, the three
# namespaces, and the bridge. Idempotent: safe to run when nothing is up.
# Run with sudo. Touches nothing real.
set -euo pipefail

BRIDGE=br-cs407
NAMESPACES=(alice bob eve)

if [[ $EUID -ne 0 ]]; then
    echo "error: must run as root (try: sudo $0)" >&2
    exit 1
fi

# Drop any iptables rules Eve left in her namespace before deleting it.
if ip netns list | grep -qw eve; then
    ip netns exec eve iptables -t nat -F 2>/dev/null || true
fi

for ns in "${NAMESPACES[@]}"; do
    # Deleting the namespace also deletes its veth, which removes the peer
    # from the bridge automatically.
    ip netns del "$ns" 2>/dev/null || true
done

# Defensive: if a previous run crashed (or a process in a namespace outlived
# the netns delete), its veth can be orphaned in the root namespace, which would
# make the next netns_up.sh fail with "File exists". Remove any that remain.
for ns in "${NAMESPACES[@]}"; do
    ip link del "veth-$ns" 2>/dev/null || true
done

ip link del "$BRIDGE" 2>/dev/null || true

echo "torn down: namespaces ${NAMESPACES[*]}, bridge $BRIDGE, Eve's nat rules"
