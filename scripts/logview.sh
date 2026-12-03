#!/usr/bin/env bash
#
# logview.sh — what the LOG pane of ./start runs.
#
#   scripts/logview.sh STATE_FILE LOG_FILE SPOOF_FILE
#
# Follows (tail -n +1 -F) LOG_FILE, SPOOF_FILE or Eve's current recording,
# whichever STATE_FILE names ("log", "spoof" or "rec"; missing or anything else
# means "log"). SIGUSR1 makes it
# re-read STATE_FILE and restart the tail on the selected file (console.sh
# `view` does that). Only one tail ever runs; it is stopped on every switch and
# when the pane goes away.
#
# SPOOF_FILE is a copy of the ARP spoofer's pane output (tmux pipe-pane, set up
# by console.sh open_plumbing); it is empty while no spoofer has run.
#
# The recording's absolute path is the tmux server option @cs407_rec (and a
# short note on where it came from, @cs407_rec_note), set by console.sh when a
# stage with the `record` beat starts; empty until then. The rec view shows the
# file exactly as Eve writes it (JSON lines: the {"stage": ...} header, then one
# {"dir": ..., "body": "<hex>"} per frame), after one line naming the file.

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
    elif [[ $mode == rec ]]; then
        file=$(tmux show-options -gqv @cs407_rec 2>/dev/null)
        if [[ -z $file ]]; then
            echo "no recording active (run a stage with the 'record' beat, e.g. stage 1c record)"
        else
            note=$(tmux show-options -gqv @cs407_rec_note 2>/dev/null)
            echo "== $file${note:+ ($note)} =="
            [[ -e $file ]] || echo "(not written yet; Eve creates it when she starts)"
        fi
    fi
    if [[ -n $file ]]; then
        tail -n +1 -F "$file" 2>/dev/null &
    else
        sleep infinity &  # nothing to follow yet; a switch (USR1) ends it
    fi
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
