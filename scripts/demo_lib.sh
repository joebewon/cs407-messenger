# shellcheck shell=bash
#
# demo_lib.sh — the stage logic shared by ./setup and ./start (scripts/console.sh).
# It is sourced, never run. It knows every stage and beat's exact commands, the
# start order (Bob, then Eve, then Alice, each after the previous one listens),
# key auto-generation, stage-3 fingerprint pinning and the stage-0 interception
# order. The caller owns tmux: how panes are made, how a command is started in
# one, and how the hidden "plumbing" window is opened.
#
# The caller must set:
#   REPO_DIR SCRIPTS_DIR MESSENGER   paths
#   DEMO_USER                        the human Alice/Bob/Eve and keygen run as
# and define:
#   die MSG / note MSG               print an error and stop / print progress
#   tm ARGS...                       run a tmux command on the right server
#   build_layout TITLE               make the three panes and set the globals
#                                    ALICE_PANE EVE_PANE BOB_PANE
#   pane_run PANE CMD                start shell command line CMD in PANE
#   open_plumbing CMD                start CMD in a hidden window "plumbing"
#
# Privilege: the functions work both from a normal user (./setup: root steps go
# through `sudo -n`) and from root (./start: user steps go through
# `sudo -u "$DEMO_USER"`).

BRIDGE=br-cs407 # must match scripts/netns_up.sh

# Eve's MAC; Alice's cache shows it for 10.0.0.2 once the ARP spoof has landed.
EVE_MAC=02:00:00:00:00:03

# How many 0.1 s polls wait_listen allows (default 100 = ~10 s).
LISTEN_TRIES=${LISTEN_TRIES:-100}

ALICE_PANE="" EVE_PANE="" BOB_PANE=""

# ---------------------------------------------------------------------------
# Privilege helpers.
# ---------------------------------------------------------------------------
# Run a command as root: directly if we are root, else via cached sudo.
as_root() {
    if [[ $EUID -eq 0 ]]; then "$@"; else sudo -n "$@"; fi
}

# True when we are root but the demo processes should run as someone else.
need_user_drop() {
    [[ $EUID -eq 0 && -n ${DEMO_USER:-} && $DEMO_USER != root ]]
}

# Run a command as the demo user (keygen, fingerprint).
as_user() {
    if need_user_drop; then sudo -u "$DEMO_USER" -- "$@"; else "$@"; fi
}

# Prefix for a pane command line that must run as the demo user ("" if we
# already are that user).
user_prefix() {
    if need_user_drop; then printf 'sudo -u %q -- ' "$DEMO_USER"; fi
}

# ---------------------------------------------------------------------------
# Stage / beat tables.
# ---------------------------------------------------------------------------
# Valid beats per stage (first listed is the default). A "-local" suffix selects
# the localhost fallback of a stage; it has the same beats as the base stage.
valid_beats() {
    case "${1%-local}" in
    0) echo "tamper passive" ;;
    1a) echo "tamper passive record" ;;
    1b) echo "replay tamper reflect passive record" ;;
    1c) echo "replay tamper reflect drop passive record" ;;
    2) echo "mitm passive record" ;;
    3) echo "mitm mitm-own-key passive record" ;;
    *) echo "" ;;
    esac
}

# True if a stage code names a localhost (-local) stage.
is_local_stage() { [[ ${1:-} == *-local ]]; }

# Build Eve's mode-specific arguments for a (stage, beat). Echoes the argument
# string; the caller prepends listen/upstream/stage.
eve_extra() {
    local stage=$1 beat=$2 rec_stage=${1%-local}
    case "$beat" in
    passive) echo "--mode passive" ;;
    tamper)
        if [[ ${stage%-local} == 0 ]]; then
            echo "--mode tamper --replace bob eve --replace 100 900"
        else
            # IV-flip tamper for the AES-CBC stages.
            echo '--mode tamper --known "pay bob 100 usd" --want "pay eve 900 usd"'
        fi
        ;;
    replay) echo "--mode replay" ;;
    reflect) echo "--mode reflect" ;;
    drop) echo "--mode drop --drop 2" ;;
    mitm)
        if [[ ${stage%-local} == 2 ]]; then
            echo "--mode mitm --replace bob eve --replace 100 900"
        else
            echo "--mode mitm"
        fi
        ;;
    mitm-own-key) echo "--mode mitm --identity keys/eve.pem" ;;
    record) echo "--mode passive --record recordings/${rec_stage}.jsonl" ;;
    *) return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# Polling.
# ---------------------------------------------------------------------------
# True if a tmux pane's process has exited: the pane is dead (kept by
# remain-on-exit), or the caller's pane command marked it with @exited.
pane_dead() {
    [[ $(tm display-message -p -t "$1" '#{pane_dead}#{@exited}' 2>/dev/null) == *1* ]]
}

# Poll until something is LISTENING on a port, or time out. We inspect the
# listening socket with ss rather than connecting, because Bob and Eve each
# serve exactly one session then exit — a probe connection would consume it.
#   wait_listen DESCRIPTION PORT [NAMESPACE] [PANE]
# With a namespace, the probe runs inside it as root (stage 0). With a pane,
# give up early if that pane's process has already exited.
wait_listen() {
    local desc=$1 port=$2 ns=${3:-} pane=${4:-}
    local pre=() i
    [[ -n $ns ]] && pre=(as_root ip netns exec "$ns")
    for ((i = 0; i < LISTEN_TRIES; i++)); do
        if "${pre[@]}" ss -ltnH "sport = :$port" 2>/dev/null | grep -q .; then
            return 0
        fi
        if [[ -n $pane ]] && pane_dead "$pane"; then
            die "$desc exited before listening on port $port (see its pane)"
        fi
        sleep 0.1
    done
    die "timed out waiting for $desc to listen on port $port"
}

# Poll Alice's ARP cache until the spoofer has pointed 10.0.0.2 at Eve's MAC.
wait_poison() {
    local i n
    for ((i = 0; i < 150; i++)); do
        n=$(as_root ip netns exec alice ip neigh show 10.0.0.2 2>/dev/null || true)
        [[ $n == *"$EVE_MAC"* ]] && return 0
        sleep 0.1
    done
    die "timed out waiting for Alice's ARP cache to be poisoned (expected $EVE_MAC)"
}

# ---------------------------------------------------------------------------
# Key material, generated as the demo user so the files belong to them.
# ---------------------------------------------------------------------------
ensure_psk() {
    if [[ ! -f "$REPO_DIR/keys/psk.bin" ]]; then
        note "generating keys/psk.bin"
        (cd "$REPO_DIR" && as_user "$MESSENGER" keygen psk)
    fi
}

ensure_identities() {
    local n
    for n in alice bob eve; do
        if [[ ! -f "$REPO_DIR/keys/$n.pem" ]]; then
            note "generating keys/$n.pem"
            (cd "$REPO_DIR" && as_user "$MESSENGER" keygen identity --name "$n") >/dev/null
        fi
    done
}

# ---------------------------------------------------------------------------
# Stage-0 network state (namespaces, bridge, Eve's iptables rules).
# ---------------------------------------------------------------------------
# Read-only probe; works without root.
stage0_net_up() {
    ip netns list 2>/dev/null | grep -qwE 'alice|bob|eve' && return 0
    ip link show "$BRIDGE" >/dev/null 2>&1
}

# Remove Eve's iptables rules, then the namespaces and bridge. Every process
# inside the namespaces must already be gone: a live process keeps its veth
# pinned, so deleting the namespace would orphan the veth and break the next
# launch. These scripts only ever touch the namespaces and the bridge.
stage0_net_down() {
    as_root bash "$SCRIPTS_DIR/eve_intercept.sh" off >/dev/null 2>&1 || true
    as_root bash "$SCRIPTS_DIR/netns_down.sh" >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------------------
# Per-stage key material and endpoint identity flags, shared by the real and
# the localhost launch paths. Sets BOB_KEYS and ALICE_KEYS (the extra flags
# Bob and Alice need) and generates any missing key files, owned by the demo
# user. The stage may carry a "-local" suffix; the key material is the same.
# ---------------------------------------------------------------------------
BOB_KEYS="" ALICE_KEYS=""
stage_keys() {
    local stage=${1%-local}
    BOB_KEYS="" ALICE_KEYS=""
    case "$stage" in
    1a | 1b | 1c) ensure_psk ;;
    3)
        ensure_identities
        local fp_alice fp_bob
        fp_alice=$(cd "$REPO_DIR" && as_user "$MESSENGER" fingerprint keys/alice.pem)
        fp_bob=$(cd "$REPO_DIR" && as_user "$MESSENGER" fingerprint keys/bob.pem)
        # Each side pins the OTHER's fingerprint (compared in person in real life):
        # Bob pins Alice's, Alice pins Bob's.
        BOB_KEYS="--identity keys/bob.pem --peer-fingerprint \"$fp_alice\""
        ALICE_KEYS="--identity keys/alice.pem --peer-fingerprint \"$fp_bob\""
        note "stage 3 fingerprints (in real life these are compared in person):"
        note "  alice: $fp_alice"
        note "  bob:   $fp_bob"
        ;;
    esac
}

# ---------------------------------------------------------------------------
# Launch a localhost stage (0-local, 1a-local ... 3-local, and 1a..3 under
# ./setup). Bob listens on 127.0.0.1:9000, Eve proxies :9001 -> :9000, Alice
# dials Eve. Runs in the root namespace, so it is independent of the stage-0
# network (which lives inside namespaces) and works whether or not it is up.
# ---------------------------------------------------------------------------
launch_localhost() {
    local stage=$1 beat=$2
    local extra run stage_flag=${1%-local}
    extra=$(eve_extra "$stage" "$beat")
    run=$(user_prefix)

    stage_keys "$stage"

    build_layout "stage $stage, $beat (local)"

    note "starting Bob"
    pane_run "$BOB_PANE" "$run$MESSENGER bob --stage $stage_flag $BOB_KEYS"
    wait_listen "Bob" 9000 "" "$BOB_PANE"

    note "starting Eve ($beat)"
    pane_run "$EVE_PANE" "$run$MESSENGER eve --stage $stage_flag $extra"
    wait_listen "Eve" 9001 "" "$EVE_PANE"

    note "starting Alice"
    pane_run "$ALICE_PANE" "$run$MESSENGER alice --stage $stage_flag --connect 127.0.0.1:9001 $ALICE_KEYS"
}

# ---------------------------------------------------------------------------
# Stage-0 network plumbing: namespaces + bridge, Eve's iptables steering and
# the ARP spoofer. These bring the shared network up and keep it up; the three
# actors are launched separately (launch_real_actors) so that consecutive
# stages can reuse one network.
# ---------------------------------------------------------------------------
# The ARP spoofer runs as root in a hidden window the student never shows. It
# re-advertises Eve's MAC for 10.0.0.1 and 10.0.0.2 once a second.
start_spoofer() {
    local inns="$SCRIPTS_DIR/in_ns.sh" env_pfx="SUDO_USER=$DEMO_USER"
    open_plumbing "ROOT=1 $env_pfx $inns eve $MESSENGER spoof --iface eth0 --target 10.0.0.1 --target 10.0.0.2"
}

# Build the namespaces + bridge, turn interception on and start the spoofer,
# then wait for Alice's cache to be poisoned. Idempotent only in that
# netns_up.sh rebuilds from a clean slate; callers bring this up once.
network_up() {
    # NAT modules (harmless if already present or built into the kernel).
    as_root modprobe iptable_nat nf_nat 2>/dev/null || true

    note "building namespace topology (alice/bob/eve on $BRIDGE)"
    as_root bash "$SCRIPTS_DIR/netns_up.sh" >/dev/null

    note "turning interception on (iptables REDIRECT + SNAT)"
    as_root bash "$SCRIPTS_DIR/eve_intercept.sh" on >/dev/null

    note "starting ARP spoofer (window 'plumbing')"
    start_spoofer

    note "waiting for Alice's ARP cache to be poisoned"
    wait_poison
    note "Alice's cache now points 10.0.0.2 at Eve ($EVE_MAC); network is up"
}

# ---------------------------------------------------------------------------
# Start the three actors over the REAL path, inside the stage-0 namespaces.
# The network must already be up and the layout already built (ALICE/EVE/BOB
# panes); key material (BOB_KEYS/ALICE_KEYS) must already be set by stage_keys.
# The panes must be root (scripts/in_ns.sh needs it); in_ns.sh drops Alice,
# Bob and Eve's proxy to $DEMO_USER, passed explicitly as SUDO_USER, with the
# repo as cwd so keys/ and recordings/ resolve and belong to the user.
# ---------------------------------------------------------------------------
start_real_actors() {
    local stage=$1 beat=$2
    local extra inns="$SCRIPTS_DIR/in_ns.sh" env_pfx="SUDO_USER=$DEMO_USER"
    local stage_flag=${1%-local}
    extra=$(eve_extra "$stage" "$beat")

    note "starting Bob in namespace bob (0.0.0.0:9000)"
    pane_run "$BOB_PANE" "$env_pfx $inns bob $MESSENGER bob --stage $stage_flag --listen 0.0.0.0:9000 $BOB_KEYS"
    wait_listen "Bob" 9000 bob "$BOB_PANE"

    note "starting Eve in namespace eve (0.0.0.0:9001, --upstream original, $beat)"
    pane_run "$EVE_PANE" "$env_pfx $inns eve $MESSENGER eve --stage $stage_flag --listen 0.0.0.0:9001 --upstream original $extra"
    wait_listen "Eve" 9001 eve "$EVE_PANE"

    note "starting Alice in namespace alice (she dials Bob's real address 10.0.0.2:9000)"
    pane_run "$ALICE_PANE" "$env_pfx $inns alice $MESSENGER alice --stage $stage_flag --connect 10.0.0.2:9000 $ALICE_KEYS"
}

# ---------------------------------------------------------------------------
# Launch a real stage for the console (./start): the network is already up
# (network_up on the first stage, or the reuse/verify path on later ones), so
# we only build the layout and start the actors in it.
# ---------------------------------------------------------------------------
launch_real_actors() {
    local stage=$1 beat=$2
    stage_keys "$stage"
    build_layout "stage $stage, $beat (real)"
    start_real_actors "$stage" "$beat"
}

# ---------------------------------------------------------------------------
# Stage 0 for ./setup: build the layout (which creates the tmux session the
# spoofer's hidden window lives in), bring the network up fresh, then start
# the actors. ./setup tears everything down before and after, so no network
# is ever reused.
# ---------------------------------------------------------------------------
launch_stage0() {
    local beat=$1
    stage_keys 0
    build_layout "stage 0, $beat (real)"
    network_up
    start_real_actors 0 "$beat"
}
