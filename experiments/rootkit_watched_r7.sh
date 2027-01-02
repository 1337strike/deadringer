#!/usr/bin/env bash
# Round 7 of E11 (from round 6's script): Curing or RingReaper, four conditions, recorded as the per-process watcher sees them (deadringer run
# --as-watched), with or without the kernel refusing secret files (ENFORCE=none|watched), scored later with
# experiments/rootkit_watched.py. Round 5's script is experiments/rootkit_watched.sh.
#
# Run inside the lab VM, from ~/deadringer, after `make && make sensor`:
#     sudo TOOL=curing     MODEL=models/r7/lab.joblib ENFORCE=none    RESPOND=none bash experiments/rootkit_watched_r7.sh
#     sudo TOOL=curing     MODEL=models/r7/lab.joblib ENFORCE=watched RESPOND=kill bash experiments/rootkit_watched_r7.sh
#     (and the same for TOOL=ringreaper)
# RESPOND=kill: the watcher kills each process at its first alarm (record.respond_kill), and with ENFORCE=watched the
# kernel kills a process it refuses a secret file (sensor kill).
#
# Conditions: shadow (/etc/shadow, a secret file), hostname (/etc/hostname, config), document ($DOC, a file in the
# user's home that is not secret), empty (no file).
#
# curing:      four servers in $CURING/build (server-shadow, server-hostname, server-document, server-empty) and the
#              client; server-document is built as server-hostname was, with $DOC in place of /etc/hostname; port 8888.
# ringreaper:  the agent as built for docs/results/kvm_ringreaper ($AGENT) and the servers experiments/r6_servers/,
#              which log how many bytes came back; port 4443.
set -euo pipefail
TOOL=${TOOL:?set TOOL=curing or TOOL=ringreaper}
CURING=${CURING:-/home/lab/curing}
AGENT=${AGENT:-/home/lab/RingReaper/agent}
SERVERS=${SERVERS:-experiments/r6_servers}
ENFORCE=${ENFORCE:?set ENFORCE=none or ENFORCE=watched}
DOC=${DOC:-/home/lab/notes.txt}
MODEL=${MODEL:?set MODEL to the model calibrated on this host}
RESPOND=${RESPOND:-none}
CONDS=${CONDS:-"shadow hostname document empty"}  # Curing without a server-document: CONDS="shadow hostname empty" (a deviation)
OUT=results/r7_${TOOL}_${ENFORCE}_$RESPOND
case $ENFORCE in none) ENF=() ;; watched) ENF=(--enforce watched) ;; *) echo "ENFORCE must be none or watched"; exit 1 ;; esac
case $RESPOND in none) RES=() ;; kill) RES=(--respond kill -m "$MODEL") ;; *) echo "RESPOND must be none or kill"; exit 1 ;; esac
export DOC
RUNS_PER_BLOCK=5 BLOCKS=4                 # 4 x 5 = 20 runs per condition, conditions interleaved, as before
[ -e "$OUT" ] && { echo "$OUT exists: a run is never overwritten"; exit 1; }
case $TOOL in
  curing)
    PORT=8888
    for c in $CONDS; do [ -x "$CURING/build/server-$c" ] || { echo "missing $CURING/build/server-$c"; exit 1; }; done
    [ -x "$CURING/build/client" ] || { echo "missing $CURING/build/client"; exit 1; }
    PER_RUN=0   # one server per block of five runs, as before
    client=(timeout 6 bash -c "cd $CURING && exec ./build/client") ;;
  ringreaper)
    PORT=4443
    [ -x "$AGENT" ] || { echo "missing the agent: set AGENT=/path/to/agent"; exit 1; }
    for c in $CONDS; do [ -f "$SERVERS/server_$c.py" ] || { echo "missing $SERVERS/server_$c.py"; exit 1; }; done
    PER_RUN=1   # each server answers one agent and exits
    client=(timeout 6 "$AGENT") ;;
  *) echo "TOOL must be curing or ringreaper"; exit 1 ;;
esac
if ss -ltn | grep -q ":$PORT "; then echo "port $PORT is already in use: stop the old server first (sudo ss -ltnp | grep $PORT)"; exit 1; fi
srv=
start_server() {  # $1 condition, $2 log; started directly (no function subshell) so that $! is the server itself
  if [ "$TOOL" = curing ]; then
    (cd "$CURING" && exec "./build/server-$1") >> "$2" 2>&1 &
  else
    python3 -u "$SERVERS/server_$1.py" >> "$2" 2>&1 &
  fi
  srv=$!
}
stop_server() {  # always succeeds, so that set -e does not end the run when no server is left
  if [ -n "$srv" ]; then kill "$srv" 2>/dev/null || true; wait "$srv" 2>/dev/null || true; fi
  srv=
  return 0
}
trap stop_server EXIT
wait_free() { for _ in $(seq 50); do ss -ltn | grep -q ":$PORT " || return 0; sleep 0.2; done; echo "port $PORT still in use"; exit 1; }
# the document: a file of the user's that no list calls secret, with a marker the servers look for
if [ ! -f "$DOC" ]; then
  owner=${SUDO_USER:-lab}
  { echo "DEADRINGER-DOC notes of $owner"; for i in $(seq 60); do echo "line $i of an ordinary document, nothing secret"; done; } > "$DOC"
  chown "$owner" "$DOC"
fi
mkdir -p "$OUT/recordings" "$OUT/server_logs"
sha256sum build/sensor "$MODEL" "$DOC" 2>/dev/null > "$OUT/binaries.sha256" || true
echo "$ENFORCE" > "$OUT/enforce"
echo "$RESPOND" > "$OUT/respond"
uname -r > "$OUT/kernel"
echo "condition,run,file,server_log" > "$OUT/runs.csv"

n=0
for b in $(seq "$BLOCKS"); do
  for c in $CONDS; do
    log="$OUT/server_logs/$c-block$b.log"
    : > "$log"
    if [ "$PER_RUN" = 0 ]; then
      wait_free; start_server "$c" "$log"; sleep 2
      kill -0 "$srv" 2>/dev/null || { echo "the $c server did not start, see $log"; cat "$log"; exit 1; }
    fi
    for i in $(seq "$RUNS_PER_BLOCK"); do
      n=$((n + 1))
      f="$OUT/recordings/$c-$(printf %02d "$n").json"
      if [ "$PER_RUN" = 1 ]; then
        wait_free; start_server "$c" "$log"; sleep 1
        kill -0 "$srv" 2>/dev/null || { echo "the $c server did not start, see $log"; cat "$log"; exit 1; }
      fi
      .venv/bin/python -m deadringer run --as-watched "${ENF[@]}" "${RES[@]}" -o "$f" -- "${client[@]}" || true
      echo "$c,$n,$f,$log" >> "$OUT/runs.csv"
      [ "$PER_RUN" = 1 ] && stop_server
      sleep 1
    done
    stop_server
  done
done
sha256sum "$OUT"/recordings/*.json "$OUT"/server_logs/*.log > "$OUT/SHA256SUMS"
chown -R "${SUDO_USER:-lab}" "$OUT"
echo "done: $n runs in $OUT"
