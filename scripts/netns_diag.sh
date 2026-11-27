#!/usr/bin/env bash
# Diagnose why the nat REDIRECT failed on this WSL2 kernel, and try to fix it by
# loading the nat modules on the host. Run with sudo. Prints which backend works;
# whichever line ends in "WORKS" is the one the real demo will use.
set -uo pipefail

echo "== iptables backend =="
iptables -V || true
nft --version 2>/dev/null || echo "  (no nft binary)"

echo
echo "== currently loaded netfilter modules =="
lsmod | grep -E 'nat|nf_tables|iptable|nfnetlink' || echo "  (none loaded)"

echo
echo "== try loading nat modules on the host =="
for m in nf_tables nft_chain_nat nf_nat iptable_nat ip_tables; do
    if modprobe "$m" 2>/dev/null; then
        echo "  loaded $m"
    else
        echo "  could not load $m (may be built-in or absent)"
    fi
done

echo
echo "== test 1: iptables-legacy nat in the host namespace =="
if iptables-legacy -t nat -A OUTPUT -p tcp --dport 65123 -j REDIRECT --to-ports 65124 2>/dev/null; then
    iptables-legacy -t nat -D OUTPUT -p tcp --dport 65123 -j REDIRECT --to-ports 65124
    echo "  iptables-legacy nat WORKS"
else
    echo "  iptables-legacy nat fails"
fi

echo
echo "== test 2: iptables (default backend) nat in the host namespace =="
if iptables -t nat -A OUTPUT -p tcp --dport 65123 -j REDIRECT --to-ports 65124 2>/dev/null; then
    iptables -t nat -D OUTPUT -p tcp --dport 65123 -j REDIRECT --to-ports 65124
    echo "  iptables (default) nat WORKS"
else
    echo "  iptables (default) nat fails"
fi

echo
echo "== test 3: nft nat =="
if nft add table ip diagnat 2>/dev/null \
    && nft add chain ip diagnat pre '{ type nat hook prerouting priority -100 ; }' 2>/dev/null \
    && nft add rule ip diagnat pre tcp dport 65123 redirect to :65124 2>/dev/null; then
    nft delete table ip diagnat
    echo "  nft nat WORKS"
else
    nft delete table ip diagnat 2>/dev/null || true
    echo "  nft nat fails"
fi

echo
echo "== test 4: the redirect inside a fresh namespace (after modules loaded) =="
ip netns add diagns 2>/dev/null || true
if ip netns exec diagns iptables -t nat -A PREROUTING -p tcp --dport 9000 -j REDIRECT --to-ports 9001 2>/dev/null; then
    ip netns exec diagns iptables -t nat -D PREROUTING -p tcp --dport 9000 -j REDIRECT --to-ports 9001
    echo "  nat inside a namespace WORKS (this is what the demo needs)"
else
    echo "  nat inside a namespace still fails"
fi
ip netns del diagns 2>/dev/null || true

echo
echo "Done. Report back the lines ending in WORKS or fails."
