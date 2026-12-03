#!/usr/bin/env bash
#
# logview.sh — what the LOG pane of ./start runs.
#
#   scripts/logview.sh STATE_FILE LOG_FILE SPOOF_FILE
#
# Follows (tail -n +1 -F) LOG_FILE or SPOOF_FILE, whichever STATE_FILE names
# ("log" or "spoof"; missing or anything else means "log"). SIGUSR1 makes it
# re-read STATE_FILE and restart the tail on the selected file (console.sh
# `view` does that). Only one tail ever runs; it is stopped on every switch and
# when the pane goes away.
#
# SPOOF_FILE is a copy of the ARP spoofer's pane output (tmux pipe-pane, set up
# by console.sh open_plumbing); it is empty while no spoofer has run.

STATE_FILE=${1:?} LOG_FILE=${2:?} SPOOF_FILE=${3:?}

# Ctrl-C / Ctrl-\ / Ctrl-Z in the LOG pane must not stop the view (ignored
# signals stay ignored in the tail too); typing there is not echoed.
trap '' INT QUIT TSTP
stty -echo 2>/dev/null

tail_pid=""
stop_tail() {
    if [[ -n $tail_pid ]]; then
        kill "$tail_pid" 2>/dev/null
        wait "$tail_pid" 2>/dev/null
        tail_pid=""
    fi
}
trap ':' USR1
trap 'stop_tail; exit 0' HUP TERM

while :; do
    mode=$(cat "$STATE_FILE" 2>/dev/null)
    file=$LOG_FILE
    if [[ $mode == spoof ]]; then
        file=$SPOOF_FILE
        if [[ ! -s $SPOOF_FILE ]]; then
            echo "no ARP spoofer running (no stage has brought the network up, or 'net down')"
        fi
    fi
    tail -n +1 -F "$file" 2>/dev/null &
    tail_pid=$!
    # Returns when the tail exits or a signal (USR1: switch) arrives.
    wait "$tail_pid"
    if kill -0 "$tail_pid" 2>/dev/null; then
        stop_tail
    else
        tail_pid=""
        sleep 0.5 # the tail died by itself: do not spin
    fi
    # Start the new view on a clean pane, scrollback included (as `clear`
    # does: reset the pane's terminal, drop its history).
    sleep 0.1
    if [[ -n ${TMUX_PANE:-} ]]; then
        tmux send-keys -R -t "$TMUX_PANE" 2>/dev/null
        tmux clear-history -t "$TMUX_PANE" 2>/dev/null
    else
        printf '\033[H\033[2J'
    fi
done
