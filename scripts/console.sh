#!/usr/bin/env bash
#
# console.sh — the CONTROL pane of ./start (the `cs407>` prompt).
#
#   scripts/console.sh repl    --user NAME --repo DIR   run the prompt
#   scripts/console.sh cleanup --user NAME --repo DIR   remove a previous run
#
# ./start runs this as root inside its own root tmux server (socket "cs407").
# Every pane of that server is root, so nothing here ever asks for a password;
# Alice, Bob, Eve and keygen still run as NAME, the student who ran ./start.
#
# The stage logic itself (commands, start order, keys, fingerprints, stage-0
# interception order) is shared with ./setup in scripts/demo_lib.sh.
#
# No `set -e` here on purpose: a failing command must never kill the prompt.
# Each stage launch runs in a subshell with `set -euo pipefail`, so a launch
# error ends only that subshell and is reported at the prompt.

set -o pipefail
export PATH="$PATH:/usr/sbin:/sbin"

SOCKET=cs407            # ./start's root tmux server
SESSION=cs407
SETUP_SOCKET=cs407-root # ./setup's root server (stage 0), cleaned up too

MODE=${1:-}
shift || true
DEMO_USER="" REPO_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
    --user) DEMO_USER=${2:-}; shift 2 ;;
    --repo) REPO_DIR=${2:-}; shift 2 ;;
    *) echo "console.sh: unknown argument '$1'" >&2; exit 2 ;;
    esac
done
[[ -n $REPO_DIR ]] || REPO_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[[ -n $DEMO_USER ]] || DEMO_USER=${SUDO_USER:-$(id -un)}
SCRIPTS_DIR="$REPO_DIR/scripts"
MESSENGER="$REPO_DIR/.venv/bin/messenger"

# Panes of the demo window. CONTROL_PANE is this pane (tmux sets TMUX_PANE).
CONTROL_PANE=${TMUX_PANE:-}
CURRENT=""              # "1c, replay" while a stage is up

# Python's first start can be slow on WSL2; give each process ~20 s to listen.
LISTEN_TRIES=200

# ---------------------------------------------------------------------------
# Output and the hooks demo_lib.sh needs.
# ---------------------------------------------------------------------------
say() { printf '%s\n' "$*"; }
note() { printf '  %s\n' "$*"; }
err() { printf 'error: %s\n' "$*"; }
die() { err "$*"; exit 1; }   # only ever reached inside a launch subshell

tm() { tmux -L "$SOCKET" "$@"; }

# Make the three stage panes BELOW the control pane, left to right ALICE, EVE,
# BOB, equal widths. Each starts as a blank placeholder that pane_run replaces.
build_layout() {
    local title=$1 hold="exec sleep infinity"
    ALICE_PANE=$(tm split-window -v -d -l 70% -t "$CONTROL_PANE" -c "$REPO_DIR" -P -F '#{pane_id}' "$hold")
    EVE_PANE=$(tm split-window -h -d -l 67% -t "$ALICE_PANE" -c "$REPO_DIR" -P -F '#{pane_id}' "$hold")
    BOB_PANE=$(tm split-window -h -d -l 50% -t "$EVE_PANE" -c "$REPO_DIR" -P -F '#{pane_id}' "$hold")
    tm set-option -p -t "$ALICE_PANE" @title "ALICE"
    tm set-option -p -t "$EVE_PANE" @title "EVE — $title"
    tm set-option -p -t "$BOB_PANE" @title "BOB"
}

# Replace a pane's placeholder with `clear; CMD`, then hold the pane open so
# the output stays readable after the process exits. (tmux's remain-on-exit
# would scroll the top line away when it prints "Pane is dead", which can hide
# a one-line error.) The hold marks the pane @exited, which wait_listen checks,
# turns echo off so stray typing does not clutter it, and sleeps until `end`.
# `trap : INT` keeps the hold alive if the student Ctrl-Cs the process.
# shellcheck disable=SC2016 # expanded later, inside the pane
PANE_HOLD='st=$?; tmux set-option -p -t "$TMUX_PANE" @exited 1 2>/dev/null; stty -echo 2>/dev/null; printf "\n[exited, status %s]\n" "$st"; exec sleep infinity'
pane_run() { tm respawn-pane -k -t "$1" -c "$REPO_DIR" "trap : INT; clear; $2; $PANE_HOLD"; }

# Stage 0's ARP spoofer: a hidden window (-d: the student never sees it).
open_plumbing() { tm new-window -d -t "$SESSION:" -n plumbing -c "$REPO_DIR" "clear; $1"; }

# shellcheck source=scripts/demo_lib.sh
source "$SCRIPTS_DIR/demo_lib.sh"

# ---------------------------------------------------------------------------
# Process bookkeeping for teardown.
# ---------------------------------------------------------------------------
# Print the given pids and all their descendants.
descendants() {
    ps -e -o pid=,ppid= | awk -v roots="$*" '
        BEGIN { n = split(roots, r, " "); for (i = 1; i <= n; i++) keep[r[i]] = 1 }
        { parent[$1] = $2 }
        END {
            do {
                changed = 0
                for (p in parent)
                    if (!(p in keep) && (parent[p] in keep)) { keep[p] = 1; changed = 1 }
            } while (changed)
            for (p in keep) print p
        }'
}

# Wait up to ~3 s for the given pids to exit, then SIGKILL any left. Alice, Bob
# and Eve must be gone before the namespaces are deleted (see stage0_net_down).
reap() {
    local i p alive
    for ((i = 0; i < 30; i++)); do
        alive=()
        for p in "$@"; do kill -0 "$p" 2>/dev/null && alive+=("$p"); done
        [[ ${#alive[@]} -eq 0 ]] && return 0
        set -- "${alive[@]}"
        sleep 0.1
    done
    kill -KILL "$@" 2>/dev/null
    sleep 0.2
}

# Process ids of every pane of a tmux server (except the control pane) and
# their descendants.   server_pids TMUX_ARGS...
server_pids() {
    local roots
    roots=$("$@" list-panes -a -F '#{pane_id} #{pane_pid}' 2>/dev/null \
        | awk -v c="$CONTROL_PANE" '$1 != c { print $2 }')
    [[ -n $roots ]] && descendants "$roots"
}

# Stop the stage-0 ARP spoofer first, if it runs, and give it ~2 s to re-ARP
# both sides so Alice's and Bob's caches heal while the namespaces still exist.
#   stop_spoofer TMUX_ARGS...
stop_spoofer() {
    local line
    "$@" list-windows -t "$SESSION" -F '#{window_name}' 2>/dev/null | grep -qx plumbing || return 0
    say "stopping the ARP spoofer (it re-ARPs both sides so the caches heal; ~2 s)"
    "$@" send-keys -t "$SESSION:plumbing" C-c 2>/dev/null
    sleep 2
    line=$("$@" capture-pane -p -S -50 -t "$SESSION:plumbing" 2>/dev/null | grep -m1 'restored:')
    [[ -n $line ]] && note "spoofer: restored:${line#*restored:}"
    return 0
}

# ---------------------------------------------------------------------------
# end: tear the current stage down. Idempotent; the control pane stays.
# Order (as in ./setup): spoofer Ctrl-C and wait, then Alice/Bob/Eve, then
# Eve's iptables rules, then the namespaces and bridge.
# ---------------------------------------------------------------------------
end_stage() {
    local quiet=${1:-} did=0 panes pids p
    stop_spoofer tm

    mapfile -t panes < <(tm list-panes -s -t "$SESSION" -F '#{pane_id}' 2>/dev/null | grep -vx -- "$CONTROL_PANE")
    if [[ ${#panes[@]} -gt 0 ]]; then
        [[ -n $quiet ]] || say "closing the ALICE, EVE and BOB panes"
        mapfile -t pids < <(server_pids tm)
        for p in "${panes[@]}"; do tm kill-pane -t "$p" 2>/dev/null; done
        [[ ${#pids[@]} -gt 0 ]] && reap "${pids[@]}"
        did=1
    fi

    if stage0_net_up; then
        say "removing Eve's iptables rules, the namespaces and the bridge"
        stage0_net_down
        did=1
    fi

    [[ -n $CONTROL_PANE ]] && tm select-pane -t "$CONTROL_PANE" 2>/dev/null
    if [[ $did -eq 1 ]]; then
        say "ended${CURRENT:+ stage $CURRENT}."
    elif [[ -z $quiet ]]; then
        say "nothing is running."
    fi
    CURRENT=""
}

# ---------------------------------------------------------------------------
# cleanup (called by ./start before it starts a fresh console): remove what a
# previous console or ./setup stage 0 left behind, in the same order.
# ---------------------------------------------------------------------------
stop_server() {
    local t=(tmux -L "$1") pids
    "${t[@]}" has-session 2>/dev/null || return 0
    say "start: cleaning up a previous run (tmux socket $1)"
    stop_spoofer "${t[@]}"
    mapfile -t pids < <(server_pids "${t[@]}")
    "${t[@]}" kill-server 2>/dev/null
    [[ ${#pids[@]} -gt 0 ]] && reap "${pids[@]}"
    return 0
}

cleanup_previous() {
    CONTROL_PANE=""
    stop_server "$SOCKET"
    stop_server "$SETUP_SOCKET"
    if stage0_net_up; then
        say "start: removing leftover stage-0 namespaces, bridge and iptables rules"
        stage0_net_down
    fi
}

# ---------------------------------------------------------------------------
# stage <code> [beat]
# ---------------------------------------------------------------------------
cmd_stage() {
    local stage=${1:-} beat=${2:-} beats rc
    if [[ -z $stage || $# -gt 2 ]]; then
        err "usage: stage <code> [beat]   (type 'help' for the codes)"
        return
    fi
    beats=$(valid_beats "$stage")
    if [[ -z $beats ]]; then
        err "unknown stage '$stage'. stages: 0 0-local 1a 1b 1c 2 3"
        return
    fi
    beat=${beat:-${beats%% *}}
    if [[ " $beats " != *" $beat "* ]]; then
        err "unknown beat '$beat' for stage $stage. beats: $beats"
        return
    fi

    end_stage quiet

    if [[ $stage != 0 ]] && ss -ltnH '( sport = :9000 or sport = :9001 )' | grep -q .; then
        err "port 9000 or 9001 is already in use (an old ./setup demo? run ./setup down):"
        ss -ltnpH '( sport = :9000 or sport = :9001 )' | awk '{ print "  " $4, $6 }'
        return
    fi

    say "starting stage $stage, $beat"
    (
        set -euo pipefail
        if [[ $stage == 0 ]]; then
            command -v iptables >/dev/null || die "iptables not found — install it: sudo apt install iptables"
            launch_stage0 "$beat"
        else
            launch_localhost "$stage" "$beat"
        fi
        tm select-pane -t "$ALICE_PANE"
    )
    rc=$?
    CURRENT="$stage, $beat"
    if [[ $rc -eq 0 ]]; then
        say "stage $stage ($beat) running — type in ALICE, e.g. pay bob 100 usd; click here (or Ctrl-b ↑) and type 'end' when done"
    elif [[ $rc -gt 128 ]]; then
        err "interrupted. type 'end' to clean up."
    else
        err "stage $stage did not start (the panes show why). type 'end' to clean up, or try again."
    fi
}

cmd_help() {
    cat <<'EOF'
commands:
  stage <code> [beat]   start a stage (ends the running one first)
  end                   stop the running stage
  exit | quit | Ctrl-D  end, close the console, back to your terminal
  help                  this list

stage    what it adds                              beats (first = default)
  0        real interception (namespaces + ARP)    tamper passive
  0-local  stage-0 attack on localhost             tamper passive
  1a       AES-CBC, pre-shared key                 tamper passive record
  1b       encrypt-then-MAC                        replay tamper reflect passive record
  1c       sequence numbers + direction            replay tamper reflect drop passive record
  2        X25519 key exchange                     mitm passive record
  3        signed handshake, pinned fingerprints   mitm mitm-own-key passive record

examples: stage 0    stage 1c    stage 1c drop    stage 3 mitm-own-key
panes: click one, or Ctrl-b then an arrow key (Ctrl-b ↑ comes back here).
EOF
}

cmd_exit() {
    end_stage quiet
    say "bye."
    tm kill-server   # ends this pane too; ./start's attach then returns
    exit 0
}

# ---------------------------------------------------------------------------
# The prompt.
# ---------------------------------------------------------------------------
# Ctrl-C at the prompt: show the abandoned line with ^C and give a fresh
# prompt, like an interactive shell. readline forces signals on while it reads,
# so while reading we make ^C an ordinary key (stty intr undef) bound to this.
ctrl_c() {
    printf 'cs407> %s^C\n' "$READLINE_LINE"
    READLINE_LINE=""
    READLINE_POINT=0
}

repl() {
    local line words st
    # Ctrl-C while a command runs must not kill the console either: the trap
    # ignores it here, while a stage launch (a subshell, which resets traps)
    # is interrupted and reported.
    trap ':' INT
    bind -x '"\C-c": ctrl_c' 2>/dev/null
    set -o history
    HISTFILE=

    say "CS 407 demo console (running as root; Alice, Bob and Eve run as $DEMO_USER)."
    say "type 'help' for commands, e.g.  stage 1c"
    while true; do
        line=""
        stty intr undef 2>/dev/null
        IFS= read -r -e -p 'cs407> ' line
        st=$?
        stty intr '^C' 2>/dev/null
        if [[ $st -gt 128 ]]; then continue; fi   # interrupted read
        if [[ $st -ne 0 ]]; then                   # Ctrl-D
            echo
            cmd_exit
        fi
        read -r -a words <<<"$line"
        [[ ${#words[@]} -eq 0 ]] && continue
        history -s -- "$line"
        case "${words[0]}" in
        stage) cmd_stage "${words[@]:1}" ;;
        end) end_stage ;;
        exit | quit) cmd_exit ;;
        help | '?') cmd_help ;;
        *) err "unknown command '${words[0]}'. type 'help' for the list." ;;
        esac
    done
}

case "$MODE" in
repl) repl ;;
cleanup) cleanup_previous ;;
*)
    echo "usage: $0 repl|cleanup --user NAME --repo DIR   (started by ./start)" >&2
    exit 2
    ;;
esac
