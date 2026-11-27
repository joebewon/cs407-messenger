#!/usr/bin/env bash
# Smoke test: does this kernel (WSL2) support the networking the demo needs?
# Creates two namespaces on a bridge, pings across, checks iptables NAT and
# IP forwarding, then tears it all down. Run with sudo. Touches nothing real:
# the bridge has no uplink.
set -euo pipefail

BR=brsmoke
NS_A=smoke-a
NS_B=smoke-b
ok() { printf '  OK   %s\n' "$1"; }

cleanup() {
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    ip link del "$BR" 2>/dev/null || true
}
trap cleanup EXIT

echo "== building topology =="
ip link add "$BR" type bridge
ip link set "$BR" up
for n in "$NS_A" "$NS_B"; do
    ip netns add "$n"
    ip link add "veth-$n" type veth peer name eth0 netns "$n"
    ip link set "veth-$n" master "$BR" up
    ip -n "$n" link set lo up
    ip -n "$n" link set eth0 up
done
ip -n "$NS_A" addr add 10.99.0.1/24 dev eth0
ip -n "$NS_B" addr add 10.99.0.2/24 dev eth0
ok "veth + bridge + namespaces created"

echo "== connectivity =="
if ip netns exec "$NS_A" ping -c1 -W2 10.99.0.2 >/dev/null; then
    ok "ping across the bridge"
else
    echo "  FAIL ping across the bridge"; exit 1
fi

echo "== arp table (what the spoofer will rewrite) =="
ip netns exec "$NS_A" ip neigh show || true

echo "== netfilter NAT redirect (Eve's traffic steering) =="
if ip netns exec "$NS_B" iptables -t nat -A PREROUTING -p tcp --dport 9000 \
        -j REDIRECT --to-ports 9001 2>/dev/null; then
    ip netns exec "$NS_B" iptables -t nat -D PREROUTING -p tcp --dport 9000 \
        -j REDIRECT --to-ports 9001
    ok "iptables nat REDIRECT works"
else
    echo "  FAIL iptables nat REDIRECT (missing nat table / iptables)"; exit 1
fi

echo "== ip forwarding =="
if ip netns exec "$NS_B" sysctl -qw net.ipv4.ip_forward=1; then
    ok "ip_forward settable"
else
    echo "  FAIL ip_forward"; exit 1
fi

echo
echo "ALL CHECKS PASSED — the real bridge + ARP-spoof demo will work here."
