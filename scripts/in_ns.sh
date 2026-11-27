#!/usr/bin/env bash
# Run a command inside one of the demo namespaces:
#
#   scripts/in_ns.sh NAME CMD...
#
# Roles that need no special privilege (alice, bob, eve's proxy) should run as
# the human who invoked sudo, not as root, so they use the repo's own venv and
# write no root-owned files. When SUDO_USER is set and the command is not itself
# a privileged helper, this drops to that user. The spoofer and eve_intercept.sh
# need root; invoke those with ROOT=1 (or just run them as root directly), e.g.
#
#   sudo ROOT=1 scripts/in_ns.sh eve .venv/bin/messenger spoof --iface eth0 ...
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 NAME CMD..." >&2
    exit 1
fi

NAME=$1
shift

if [[ $EUID -ne 0 ]]; then
    echo "error: must run as root (try: sudo $0 $NAME ...)" >&2
    exit 1
fi

if [[ -n "${SUDO_USER:-}" && "${ROOT:-0}" != 1 ]]; then
    exec ip netns exec "$NAME" sudo -u "$SUDO_USER" "$@"
fi
exec ip netns exec "$NAME" "$@"
