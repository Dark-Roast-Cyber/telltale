#!/bin/sh
# Builds a sample event log: made-up sessions, scanned by a real telltale after each of three rounds.
#   samples/make_log.sh path/to/telltale out-dir
set -eu
telltale=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out/home"
[ -e "$out/telltale-events.jsonl" ] && { echo "$out already has a log" >&2; exit 1; }
for round in 1 2 3; do
    python3 "$here/make_sessions.py" "$out/home" --round "$round"
    HOME="$out/home" "$telltale" scan --once --emit-activity --emit-session-risk-summary \
        --allow-fixtures --no-local-config --root "$out/home" \
        --log-path "$out/telltale-events.jsonl" --state-path "$out/state.json" >"$out/scan-$round.json"
done
