#!/usr/bin/env bash
# Build the demo topology: three namespaces (alice, bob, eve) on one bridge with
# no uplink, each with a fixed IP and a readable, locally-administered MAC. Then
# turn on forwarding in Eve, prime the ARP caches, and print each cache.
# Run with sudo. Touches nothing real: the bridge has no physical interface.
set -euo pipefail

BRIDGE=br-cs407
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
VENV_PY="$REPO_DIR/.venv/bin/python"

# namespace  ip           mac
NS_DEF=(
    "alice 10.0.0.1 02:00:00:00:00:01"
    "bob   10.0.0.2 02:00:00:00:00:02"
    "eve   10.0.0.3 02:00:00:00:00:03"
)

if [[ $EUID -ne 0 ]]; then
    echo "error: must run as root (try: sudo $0)" >&2
    exit 1
fi

# Start from a clean slate so re-running just rebuilds.
"$SCRIPT_DIR/netns_down.sh" >/dev/null

ip link add "$BRIDGE" type bridge
ip link set "$BRIDGE" up

for row in "${NS_DEF[@]}"; do
    read -r ns ip mac <<<"$row"
    veth="veth-$ns"
    ip netns add "$ns"
    ip link add "$veth" type veth peer name eth0 netns "$ns"
    ip link set "$veth" master "$BRIDGE" up
    ip -n "$ns" link set lo up
    ip -n "$ns" link set eth0 address "$mac"
    ip -n "$ns" link set eth0 up
    ip -n "$ns" addr add "$ip/24" dev eth0
done

# Eve forwards traffic she is not intercepting, and must not send ICMP
# redirects (which would tell Alice to talk to Bob directly, undoing the spoof).
ip netns exec eve sysctl -qw net.ipv4.ip_forward=1
for scope in all default eth0; do
    ip netns exec eve sysctl -qw "net.ipv4.conf.$scope.send_redirects=0"
done

# Prime the caches so the "before" picture shows the correct MACs, which the
# spoofer then overwrites. ping is simplest; fall back to a UDP poke (which also
# forces ARP resolution) on hosts without ping, e.g. this build container.
prime() {
    local from=$1 to=$2
    if command -v ping >/dev/null 2>&1; then
        ip netns exec "$from" ping -c1 -W1 "$to" >/dev/null 2>&1 || true
    else
        ip netns exec "$from" "$VENV_PY" -I -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b'x', ('$to', 9))
except OSError:
    pass
" || true
    fi
}
prime alice 10.0.0.2
prime bob 10.0.0.1
sleep 0.3

echo "topology up: alice 10.0.0.1, bob 10.0.0.2, eve 10.0.0.3 on $BRIDGE"
for row in "${NS_DEF[@]}"; do
    read -r ns _ _ <<<"$row"
    echo "== $ns: ip neigh =="
    ip netns exec "$ns" ip neigh show || true
done
