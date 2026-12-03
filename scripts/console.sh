#!/usr/bin/env bash
#
# console.sh — the CONTROL pane of ./start (the `cs407>` prompt).
#
#   scripts/console.sh repl     --user NAME --repo DIR --log FILE   run the prompt
#   scripts/console.sh cleanup  --user NAME --repo DIR              remove a previous run
#   scripts/console.sh relayout                                     re-apply pane sizes
#   scripts/console.sh view [log|spoof|rec|toggle|rectoggle]        switch the LOG pane's view
#
# ./start runs this as root inside its own root tmux server (socket "cs407").
# Every pane of that server is root, so nothing here ever asks for a password;
# Alice, Bob, Eve and keygen still run as NAME, the student who ran ./start.
#
# The window: CONTROL (this prompt, 3/4 width) and LOG (1/4) on top, 2/3 of the
# height; while a stage runs, ALICE | EVE | BOB below, 1/3 of the height. The
# prompt shows only errors and, once a stage is up, its one-line status and the
# wire diagram (scripts/wire/<stage>.txt). Progress of launch and teardown goes
# to FILE, which the LOG pane follows with tail -F.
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
VIEW_ARG=""
if [[ $MODE == view ]]; then VIEW_ARG=${1:-toggle}; shift || true; fi
DEMO_USER="" REPO_DIR="" LOG_FILE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
    --user) DEMO_USER=${2:-}; shift 2 ;;
    --repo) REPO_DIR=${2:-}; shift 2 ;;
    --log) LOG_FILE=${2:-}; shift 2 ;;
    *) echo "console.sh: unknown argument '$1'" >&2; exit 2 ;;
    esac
done
[[ -n $REPO_DIR ]] || REPO_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[[ -n $DEMO_USER ]] || DEMO_USER=${SUDO_USER:-$(id -un)}
SCRIPTS_DIR="$REPO_DIR/scripts"
MESSENGER="$REPO_DIR/.venv/bin/messenger"

# Panes of the demo window. CONTROL_PANE is this pane (tmux sets TMUX_PANE).
# ./start tags it and the LOG pane with the pane option @role (control, log);
# build_layout tags ALICE, EVE and BOB (alice, eve, bob).
CONTROL_PANE=${TMUX_PANE:-}
CUR_STAGE="" CUR_BEAT=""  # set from `stage` until `end`, even if the launch failed
CUR_FAILED=""             # 1 if that launch failed

# Python's first start can be slow on WSL2; give each process ~20 s to listen.
LISTEN_TRIES=200

# ---------------------------------------------------------------------------
# Output and the hooks demo_lib.sh needs.
# say/err: the CONTROL pane. log/note: the LOG pane (its file), or stdout when
# there is no log file (cleanup, run by ./start in the student's terminal).
# ---------------------------------------------------------------------------
say() { printf '%s\n' "$*"; }
err() { printf 'error: %s\n' "$*"; }
log() {
    if [[ -n $LOG_FILE ]]; then printf '%s\n' "$*" >>"$LOG_FILE"; else printf '%s\n' "$*"; fi
}
note() { log "  $*"; }
# Only ever reached inside a launch subshell: log the error, and keep it for
# the one-line report at the prompt.
LAST_ERROR=""
die() {
    log "error: $*"
    [[ -n $LAST_ERROR ]] && printf '%s\n' "$*" >"$LAST_ERROR"
    exit 1
}

tm() { tmux -L "$SOCKET" "$@"; }

# The pane id with @role ROLE in the demo window ("" if none).
pane_by_role() {
    tm list-panes -t "$SESSION:demo" -F '#{pane_id} #{@role}' 2>/dev/null \
        | awk -v r="$1" '$2 == r { print $1; exit }'
}

# Pane sizes: the top row (CONTROL | LOG) 2/3 of the height, LOG 1/4 of the
# width; the bottom row (ALICE | EVE | BOB, equal widths) 1/3 of the height.
# Each pane has a title line on top, counted in its row. ./start also runs this
# on every window resize (tmux would otherwise give all the change to one pane).
relayout() {
    local w h lp alice eve each
    read -r w h < <(tm display-message -p -t "$SESSION:demo" '#{window_width} #{window_height}' 2>/dev/null) || return 0
    [[ -n $w && -n $h ]] || return 0
    lp=$(pane_by_role log)
    alice=$(pane_by_role alice)
    eve=$(pane_by_role eve)
    if [[ -n $alice ]]; then
        tm resize-pane -t "$alice" -y $(((h + 1) / 3 - 1)) 2>/dev/null
    fi
    if [[ -n $lp ]]; then
        tm resize-pane -t "$lp" -x $((w - 3 * w / 4 - 1)) 2>/dev/null
    fi
    if [[ -n $alice && -n $eve ]]; then
        each=$(((w - 2) / 3))
        tm resize-pane -t "$alice" -x "$each" 2>/dev/null
        tm resize-pane -t "$eve" -x "$each" 2>/dev/null
    fi
    return 0
}

# Make the three stage panes in a row BELOW the control and log panes (-f: the
# full window width), left to right ALICE, EVE, BOB, then size them (relayout).
# Each starts as a blank placeholder that pane_run replaces.
build_layout() {
    local title=$1 hold="exec sleep infinity"
    ALICE_PANE=$(tm split-window -v -f -d -l 33% -t "$CONTROL_PANE" -c "$REPO_DIR" -P -F '#{pane_id}' "$hold")
    EVE_PANE=$(tm split-window -h -d -l 67% -t "$ALICE_PANE" -c "$REPO_DIR" -P -F '#{pane_id}' "$hold")
    BOB_PANE=$(tm split-window -h -d -l 50% -t "$EVE_PANE" -c "$REPO_DIR" -P -F '#{pane_id}' "$hold")
    tm set-option -p -t "$ALICE_PANE" @title "ALICE"
    tm set-option -p -t "$EVE_PANE" @title "EVE — $title"
    tm set-option -p -t "$BOB_PANE" @title "BOB"
    tm set-option -p -t "$ALICE_PANE" @role alice
    tm set-option -p -t "$EVE_PANE" @role eve
    tm set-option -p -t "$BOB_PANE" @role bob
    relayout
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

# Stage 0's ARP spoofer: a hidden window (-d: the student never sees it). Its
# output is also copied to the spoof file for the LOG pane's spoof view.
open_plumbing() {
    local pane
    pane=$(tm new-window -d -t "$SESSION:" -n plumbing -c "$REPO_DIR" -P -F '#{pane_id}' "clear; $1") || return
    spoof_capture "$pane"
}

# ---------------------------------------------------------------------------
# The LOG pane's three views: "log" (the console's progress, LOG_FILE), "spoof"
# (the live ARP spoofer output) and "rec" (Eve's current recording, raw). The
# pane runs scripts/logview.sh, which follows the file the state file names and
# switches on SIGUSR1. ./start creates the state and spoof files and records
# their paths in the server options @cs407_view and @cs407_spoof; a `record`
# stage sets @cs407_rec (rec_track). Nothing here ever fails a launch or teardown.
# ---------------------------------------------------------------------------
view_opt() { tm show-options -gqv "$1" 2>/dev/null; }

# The LOG pane's title for a view: all three names, the active one in reverse video.
view_title() {
    case "$1" in
    spoof) printf '%s' ' log #[reverse] SPOOF #[noreverse] rec (view / Ctrl-b v, j)' ;;
    rec) printf '%s' ' log spoof #[reverse] REC #[noreverse] (view / Ctrl-b v, j)' ;;
    *) printf '%s' '#[reverse] LOG #[noreverse] spoof rec (view / Ctrl-b v, j)' ;;
    esac
}

# After a stage with Eve's --record has started: point the rec view at that
# recording (its path as demo_lib.sh's eve_extra passes it, relative to the
# repo, where Alice/Bob/Eve run, made absolute) and show it afresh if it is the
# view on screen. Eve writes the header line when she starts, so the file
# exists by now; the viewer copes if it does not.
rec_track() {
    local stage=$1 beat=$2 extra rel abs
    extra=$(eve_extra "$stage" "$beat" 2>/dev/null) || return 0
    [[ $extra =~ --record\ ([^ ]+) ]] || return 0
    rel=${BASH_REMATCH[1]}
    if [[ $rel == /* ]]; then abs=$rel; else abs="$REPO_DIR/$rel"; fi
    tm set-option -g @cs407_rec "$abs" 2>/dev/null
    tm set-option -g @cs407_rec_note "stage $stage $beat, started $(date +%H:%M:%S)" 2>/dev/null
    view_refresh rec
    return 0
}

# Copy the spoofer pane's output (tmux pipe-pane: the spoofer itself is not
# touched, so Ctrl-C still reaches only it and it still prints its restore
# lines in its own pane) to the spoof file, without terminal escapes and CRs.
# The file starts empty for every new spoofer.
spoof_capture() {
    local f q
    f=$(view_opt @cs407_spoof)
    [[ -n $f ]] || return 0
    : >"$f" 2>/dev/null
    printf -v q '%q' "$f"
    tm pipe-pane -t "$1" "exec sed -u -e 's/\x1b\[[0-9;?]*[A-Za-z]//g' -e 's/\r\$//' >>$q" 2>/dev/null
    view_refresh spoof
    return 0
}

# Note in the spoof file that the spoofer is gone (after `net down` / exit).
spoof_stopped() {
    local f
    f=$(view_opt @cs407_spoof)
    [[ -n $f && -e $f ]] || return 0
    echo "-- no ARP spoofer running (network down: 'net down' or exit) --" >>"$f" 2>/dev/null
    return 0
}

# Restart the LOG pane's viewer if it currently shows view WHICH (or any view
# if WHICH is empty): it re-reads the state file and starts a fresh tail.
view_refresh() {
    local state lp pid
    state=$(view_opt @cs407_view)
    [[ -n $state ]] || return 0
    [[ -z ${1:-} || $(cat "$state" 2>/dev/null) == "$1" ]] || return 0
    lp=$(pane_by_role log)
    [[ -n $lp ]] || return 0
    pid=$(tm display-message -p -t "$lp" '#{pane_pid}' 2>/dev/null)
    [[ -n $pid ]] && kill -USR1 "$pid" 2>/dev/null
    return 0
}

# view [log|spoof|rec|toggle|rectoggle|init]: switch the LOG pane's view.
# toggle (plain `view`, Ctrl-b v): log -> spoof, spoof or rec -> log.
# rectoggle (Ctrl-b j): rec -> log, log or spoof -> rec.
# init: only set the title and state, used by ./start before the viewer runs.
cmd_view() {
    local want=${1:-toggle} state cur lp
    if [[ $# -gt 1 || ! $want =~ ^(log|spoof|rec|toggle|rectoggle|init)$ ]]; then
        err "usage: view [log|spoof|rec]   (no argument: toggle log/spoof)"
        return 1
    fi
    state=$(view_opt @cs407_view)
    lp=$(pane_by_role log)
    if [[ -z $state || -z $lp ]]; then
        err "the LOG pane views are not available"
        return 1
    fi
    cur=$(cat "$state" 2>/dev/null)
    [[ $cur == spoof || $cur == rec ]] || cur=log
    case "$want" in
    toggle) if [[ $cur == log ]]; then want=spoof; else want=log; fi ;;
    rectoggle) if [[ $cur == rec ]]; then want=log; else want=rec; fi ;;
    init) want=log ;;
    esac
    printf '%s\n' "$want" >"$state"
    tm set-option -p -t "$lp" @title "$(view_title "$want")" 2>/dev/null
    [[ ${1:-} == init ]] && return 0
    view_refresh
    if [[ $want == spoof ]]; then
        say "LOG pane: spoof view (live ARP spoofer output); 'view' switches back."
    elif [[ $want == rec ]]; then
        say "LOG pane: rec view (Eve's recording, as on disk); 'view' switches back."
    else
        say "LOG pane: log view."
    fi
    return 0
}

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

# Process ids of every pane of a tmux server and their descendants; from the
# prompt (CONTROL_PANE set), except the control and log panes.
#   server_pids TMUX_ARGS...
server_pids() {
    local roots
    roots=$("$@" list-panes -a -F '#{pane_pid} #{@role}' 2>/dev/null \
        | awk -v keep="${CONTROL_PANE:+console}" \
            '!(keep != "" && ($2 == "control" || $2 == "log")) { print $1 }')
    [[ -n $roots ]] && descendants "$roots"
}

# The actor panes of the running stage: ALICE, EVE and BOB. NOT the hidden
# plumbing (spoofer) window, which is part of the persistent network, nor the
# control and log panes. These are the only panes `end` touches.
stage_panes() {
    tm list-panes -s -t "$SESSION" -F '#{pane_id} #{@role}' 2>/dev/null \
        | awk '$2 == "alice" || $2 == "eve" || $2 == "bob" { print $1 }'
}

# True if a stage (the three actors) is up: one was started and not ended, or
# its ALICE/EVE/BOB panes are still there. The persistent stage-0 network
# (namespaces + spoofer) is NOT a running stage; it outlives `end`.
stage_running() {
    [[ -n $CUR_STAGE ]] && return 0
    [[ -n $(stage_panes) ]] && return 0
    return 1
}

# True if the ARP spoofer is alive: its window exists and its process has not
# exited (remain-on-exit keeps a dead window around).
spoofer_alive() {
    tm list-windows -t "$SESSION" -F '#{window_name}' 2>/dev/null | grep -qx plumbing || return 1
    ! pane_dead "$SESSION:plumbing"
}

# Stop the stage-0 ARP spoofer first, if it runs, and give it ~2 s to re-ARP
# both sides so Alice's and Bob's caches heal while the namespaces still exist.
#   stop_spoofer TMUX_ARGS...
stop_spoofer() {
    local line
    "$@" list-windows -t "$SESSION" -F '#{window_name}' 2>/dev/null | grep -qx plumbing || return 0
    log "stopping the ARP spoofer (it re-ARPs both sides so the caches heal; ~2 s)"
    "$@" send-keys -t "$SESSION:plumbing" C-c 2>/dev/null
    sleep 2
    line=$("$@" capture-pane -p -S -50 -t "$SESSION:plumbing" 2>/dev/null | grep -m1 'restored:')
    [[ -n $line ]] && note "spoofer: restored:${line#*restored:}"
    return 0
}

# Pids of the actor panes (ALICE/EVE/BOB) and their descendants, so `end` can
# reap exactly those without touching the spoofer (the plumbing window).
actor_pids() {
    local roots="" p pid
    while read -r p; do
        pid=$(tm display-message -p -t "$p" '#{pane_pid}' 2>/dev/null)
        [[ -n $pid ]] && roots+=" $pid"
    done < <(stage_panes)
    # shellcheck disable=SC2086 # roots is a space-separated pid list
    [[ -n $roots ]] && descendants $roots
}

# ---------------------------------------------------------------------------
# end: stop ONLY the three actors (ALICE/EVE/BOB). The persistent stage-0
# network — namespaces, Eve's iptables rules and the ARP spoofer — stays up so
# the next stage can reuse it; `exit` or `net down` tears it down. Idempotent.
# ---------------------------------------------------------------------------
# Progress goes to the LOG pane; the prompt only says "nothing is running.".
end_stage() {
    local quiet=${1:-} panes pids p
    mapfile -t panes < <(stage_panes)
    if [[ ${#panes[@]} -gt 0 ]]; then
        log "closing the ALICE, EVE and BOB panes"
        mapfile -t pids < <(actor_pids)
        for p in "${panes[@]}"; do tm kill-pane -t "$p" 2>/dev/null; done
        [[ ${#pids[@]} -gt 0 ]] && reap "${pids[@]}"
    fi

    [[ -n $CONTROL_PANE ]] && tm select-pane -t "$CONTROL_PANE" 2>/dev/null
    if [[ ${#panes[@]} -gt 0 || -n $CUR_STAGE ]]; then
        log "ended${CUR_STAGE:+ stage $CUR_STAGE ($CUR_BEAT)}."
        if [[ -z $quiet ]] && stage0_net_up; then
            log "network stays up (spoofer still running); 'exit' tears it down"
        fi
    elif [[ -z $quiet ]]; then
        say "nothing is running."
    fi
    CUR_STAGE="" CUR_BEAT="" CUR_FAILED=""
}

# ---------------------------------------------------------------------------
# The persistent stage-0 network: bring it up on the first real stage, verify
# and reuse it on later ones, and tear it down on `exit` / `net down`. These
# run inside the launch subshell (set -euo pipefail), so a failed probe (die)
# ends only that launch and is reported at the prompt.
# ---------------------------------------------------------------------------
# Verify the network still intercepts before a reused stage: the spoofer alive
# and Alice's cache still pointing 10.0.0.2 at Eve (and Bob's 10.0.0.1, cheap).
# Restart the spoofer if it died.
verify_network() {
    if spoofer_alive; then
        note "spoofer still running"
    else
        log "spoofer is not running; restarting it"
        tm kill-window -t "$SESSION:plumbing" 2>/dev/null || true
        start_spoofer
    fi
    note "verifying Alice's cache still points 10.0.0.2 at Eve ($EVE_MAC)"
    wait_poison
    local nb
    nb=$(as_root ip netns exec bob ip neigh show 10.0.0.1 2>/dev/null || true)
    if [[ $nb == *"$EVE_MAC"* ]]; then
        note "Bob's cache also points 10.0.0.1 at Eve"
    else
        note "Bob's cache for 10.0.0.1 not poisoned yet (the spoofer refreshes it)"
    fi
}

# Ensure the network is up: bring it up fresh, or reuse and verify it.
network_ensure() {
    if stage0_net_up; then
        log "network already up; reusing it"
        verify_network
    else
        network_up
    fi
}

# Tear the network down in the safe order: Ctrl-C the spoofer and wait for it
# to re-ARP both sides (stop_spoofer logs "spoofer: restored ..."), then Eve's
# iptables rules, the namespaces and the bridge.
network_down() {
    stop_spoofer tm
    tm kill-window -t "$SESSION:plumbing" 2>/dev/null || true
    spoof_stopped
    log "removing Eve's iptables rules, the namespaces and the bridge"
    stage0_net_down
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
    # Log files of earlier consoles (./start makes a new one each time).
    find /tmp -maxdepth 1 \( -name 'cs407-console.*.log' -o -name 'cs407-spoof.*.log' \
        -o -name 'cs407-view.*' \) -user 0 -delete 2>/dev/null
    return 0
}

# ---------------------------------------------------------------------------
# stage <code> [beat]
# ---------------------------------------------------------------------------
# The wire diagram of a stage (0-local shares stage 0's).
show_wire() {
    local file="$SCRIPTS_DIR/wire/${1%-local}.txt"
    [[ -r $file ]] || return 0
    echo
    cat "$file"
}

cmd_stage() {
    local stage=${1:-} beat=${2:-} beats rc msg
    if [[ -z $stage || $# -gt 2 ]]; then
        err "usage: stage <code> [beat]   (type 'help' for the codes)"
        return
    fi
    beats=$(valid_beats "$stage")
    if [[ -z $beats ]]; then
        err "unknown stage '$stage'. stages: 0 1a 1b 1c 2 3 (append -local for the localhost fallback, e.g. 1c-local)"
        return
    fi
    beat=${beat:-${beats%% *}}
    if [[ " $beats " != *" $beat "* ]]; then
        err "unknown beat '$beat' for stage $stage. beats: $beats"
        return
    fi

    # Every stage needs an explicit `end`: never tear one down implicitly.
    if stage_running; then
        if [[ -z $CUR_STAGE ]]; then
            err "a stage is still running — type 'end' first"
        elif [[ -n $CUR_FAILED ]]; then
            err "stage $CUR_STAGE ($CUR_BEAT) did not start but is still set up — type 'end' first"
        else
            err "stage $CUR_STAGE ($CUR_BEAT) is still running — type 'end' first"
        fi
        return
    fi

    # Ports-in-use check. A -local stage uses the root namespace's
    # 127.0.0.1:9000/9001 (so it is independent of the stage-0 network); a real
    # stage uses :9000 in ns bob and :9001 in ns eve, which only matters if the
    # network is already up (reused).
    if is_local_stage "$stage"; then
        if ss -ltnH '( sport = :9000 or sport = :9001 )' | grep -q .; then
            err "port 9000 or 9001 is already in use (an old ./setup demo? run ./setup down):"
            ss -ltnpH '( sport = :9000 or sport = :9001 )' | awk '{ print "  " $4, $6 }'
            return
        fi
    elif stage0_net_up; then
        if as_root ip netns exec bob ss -ltnH 'sport = :9000' 2>/dev/null | grep -q . \
            || as_root ip netns exec eve ss -ltnH 'sport = :9001' 2>/dev/null | grep -q .; then
            err "port 9000 (ns bob) or 9001 (ns eve) is still in use from a previous stage — type 'end' first"
            return
        fi
    fi

    # The launch's own output (progress, key generation, fingerprints, and
    # anything a step prints on failure) goes to the LOG pane.
    log ""
    log "== $(date +%H:%M:%S) stage $stage, $beat =="
    LAST_ERROR=$(mktemp)
    (
        set -euo pipefail
        if is_local_stage "$stage"; then
            launch_localhost "$stage" "$beat"
        else
            command -v iptables >/dev/null || die "iptables not found — install it: sudo apt install iptables"
            network_ensure
            launch_real_actors "$stage" "$beat"
        fi
        tm select-pane -t "$ALICE_PANE"
    ) >>"${LOG_FILE:-/dev/stdout}" 2>&1
    rc=$?
    msg=$(cat "$LAST_ERROR" 2>/dev/null)
    rm -f "$LAST_ERROR"
    LAST_ERROR=""
    CUR_STAGE=$stage CUR_BEAT=$beat CUR_FAILED=""
    if [[ $rc -eq 0 ]]; then
        rec_track "$stage" "$beat"
        log "stage $stage ($beat) is up."
        say "stage $stage ($beat) running — type in ALICE, e.g. pay bob 100 usd; click here (or Ctrl-b ↑) and type 'end' when done"
        show_wire "$stage"
        return
    fi
    CUR_FAILED=1
    if [[ $rc -gt 128 ]]; then
        log "interrupted."
        err "stage $stage ($beat) interrupted. type 'end' to clean up."
    else
        err "stage $stage ($beat) did not start${msg:+: $msg}"
        say "  details in the LOG pane (top right) and the stage panes. type 'end' to clean up, then try again."
    fi
}

# clear: empty the CONTROL and LOG panes, scrollback included. The LOG pane's
# tail keeps running; its file is not touched.
cmd_clear() {
    local lp
    clear
    [[ -n $CONTROL_PANE ]] && tm clear-history -t "$CONTROL_PANE" 2>/dev/null
    lp=$(pane_by_role log)
    if [[ -n $lp ]]; then
        tm send-keys -R -t "$lp" 2>/dev/null
        tm clear-history -t "$lp" 2>/dev/null
    fi
    return 0
}

# net down: tear the persistent stage-0 network down when no stage is running.
cmd_net() {
    if [[ ${1:-} != down ]]; then
        err "usage: net down   (tears the stage-0 network down; only when no stage is running)"
        return
    fi
    if stage_running; then
        err "a stage is still running — type 'end' first, then 'net down'"
        return
    fi
    if ! stage0_net_up; then
        say "no network is up."
        return
    fi
    log ""
    log "== $(date +%H:%M:%S) net down =="
    network_down >>"${LOG_FILE:-/dev/stdout}" 2>&1
    say "network is down."
}

cmd_help() {
    cat <<'EOF'
commands:
  stage <code> [beat]   start a stage (one at a time: 'end' the running one first)
  end                   stop the running stage (the stage-0 network stays up)
  net down              tear the stage-0 network down (only when no stage runs)
  clear                 clear this pane and the LOG pane
  view [log|spoof|rec]  LOG pane: progress log, live ARP spoofer, or Eve's recording
                        (no arg: toggle log/spoof, also Ctrl-b v; Ctrl-b j: rec/log)
  exit | quit | Ctrl-D  end, tear the network down, back to your terminal
  help                  this list

Every stage runs over the REAL path by default (namespaces + ARP spoof); the
network comes up on the first stage and stays up until 'exit' (or 'net down').
Append -local to any code for the localhost fallback (no network), e.g. 1c-local.

stage    what it adds                              beats (first = default)
  0        plaintext                               tamper passive
  1a       AES-CBC, pre-shared key                 tamper passive record
  1b       encrypt-then-MAC                        replay tamper reflect passive record
  1c       sequence numbers + direction            replay tamper reflect drop passive record
  2        X25519 key exchange                     mitm passive record
  3        signed handshake, pinned fingerprints   mitm mitm-own-key passive record

examples: stage 0    stage 1c drop    stage 3 mitm-own-key    stage 2-local
panes: click one, or Ctrl-b then an arrow key (Ctrl-b ↑ comes back here).
progress and details: the LOG pane (top right).
EOF
}

cmd_exit() {
    end_stage quiet
    # Tear the persistent stage-0 network down in the safe order (spoofer first,
    # so both caches heal, then iptables, namespaces and bridge).
    if stage0_net_up; then
        say "tearing the network down (restoring the ARP caches); see the LOG pane."
        network_down >>"${LOG_FILE:-/dev/stdout}" 2>&1
    fi
    say "bye."
    [[ -n $LOG_FILE ]] && rm -f "$LOG_FILE"
    local f
    for f in "$(view_opt @cs407_view)" "$(view_opt @cs407_spoof)"; do
        [[ -n $f ]] && rm -f "$f"
    done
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
        net) cmd_net "${words[@]:1}" ;;
        clear) cmd_clear ;;
        view) cmd_view "${words[@]:1}" ;;
        exit | quit) cmd_exit ;;
        help | '?') cmd_help ;;
        *) err "unknown command '${words[0]}'. type 'help' for the list." ;;
        esac
    done
}

case "$MODE" in
repl) repl ;;
cleanup) cleanup_previous ;;
relayout) relayout ;;
view) cmd_view "$VIEW_ARG" ;;
*)
    echo "usage: $0 repl|cleanup|relayout|view --user NAME --repo DIR [--log FILE]   (started by ./start)" >&2
    exit 2
    ;;
esac
