#!/usr/bin/env bash
# Curing or RingReaper, three conditions, recorded as the per-process watcher sees them (deadringer run --as-watched)
# and scored later with experiments/rootkit_watched.py. Round 5 of E11; the earlier runs are in docs/results/kvm_curing
# and docs/results/kvm_ringreaper.
#
# Run inside the lab VM, from ~/deadringer, after `make && make sensor`:
#     sudo TOOL=curing     bash experiments/rootkit_watched.sh
#     sudo TOOL=ringreaper bash experiments/rootkit_watched.sh
#
# curing:      three servers in $CURING/build (server-shadow, server-hostname, server-empty) and the client, as built
#              for docs/results/kvm_curing; port 8888.
# ringreaper:  the agent as built for docs/results/kvm_ringreaper ($AGENT) and its three servers
#              (docs/results/kvm_ringreaper/agent/server_*.py); port 4443.
set -euo pipefail
TOOL=${TOOL:?set TOOL=curing or TOOL=ringreaper}
CURING=${CURING:-/home/lab/curing}
AGENT=${AGENT:-/home/lab/RingReaper/agent}
SERVERS=${SERVERS:-docs/results/kvm_ringreaper/agent}
OUT=results/r5_$TOOL
RUNS_PER_BLOCK=5 BLOCKS=4                 # 4 x 5 = 20 runs per condition, conditions interleaved, as before
[ -e "$OUT" ] && { echo "$OUT exists: a run is never overwritten"; exit 1; }
case $TOOL in
  curing)
    PORT=8888
    for c in shadow hostname empty; do [ -x "$CURING/build/server-$c" ] || { echo "missing $CURING/build/server-$c"; exit 1; }; done
    [ -x "$CURING/build/client" ] || { echo "missing $CURING/build/client"; exit 1; }
    server() { (cd "$CURING" && exec "./build/server-$1"); }
    client=(timeout 6 bash -c "cd $CURING && exec ./build/client") ;;
  ringreaper)
    PORT=4443
    [ -x "$AGENT" ] || { echo "missing the agent: set AGENT=/path/to/agent"; exit 1; }
    for c in shadow hostname empty; do [ -f "$SERVERS/server_$c.py" ] || { echo "missing $SERVERS/server_$c.py"; exit 1; }; done
    server() { exec python3 -u "$SERVERS/server_$1.py"; }
    client=(timeout 6 "$AGENT") ;;
  *) echo "TOOL must be curing or ringreaper"; exit 1 ;;
esac
if ss -ltn | grep -q ":$PORT "; then echo "port $PORT is already in use: stop the old server first"; exit 1; fi
mkdir -p "$OUT/recordings" "$OUT/server_logs"
sha256sum build/sensor models/r4/mean-profile-cal.joblib 2>/dev/null > "$OUT/binaries.sha256" || true
uname -r > "$OUT/kernel"
echo "condition,run,file,server_log" > "$OUT/runs.csv"

n=0
for b in $(seq "$BLOCKS"); do
  for c in shadow hostname empty; do
    log="$OUT/server_logs/$c-block$b.log"
    server "$c" > "$log" 2>&1 &
    srv=$!
    sleep 2
    kill -0 "$srv" 2>/dev/null || { echo "the $c server did not start, see $log"; cat "$log"; exit 1; }
    for i in $(seq "$RUNS_PER_BLOCK"); do
      n=$((n + 1))
      f="$OUT/recordings/$c-$(printf %02d "$n").json"
      .venv/bin/python -m deadringer run --as-watched -o "$f" -- "${client[@]}" || true
      echo "$c,$n,$f,$log" >> "$OUT/runs.csv"
      sleep 1
    done
    kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null || true
  done
done
sha256sum "$OUT"/recordings/*.json "$OUT"/server_logs/*.log > "$OUT/SHA256SUMS"
chown -R "${SUDO_USER:-lab}" "$OUT"
echo "done: $n runs. Pack it: tar -czf ~/r5_$TOOL.tar.gz -C results r5_$TOOL"
