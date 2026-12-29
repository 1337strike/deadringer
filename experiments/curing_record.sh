#!/usr/bin/env bash
# Curing, three conditions, recorded once and scored later with every model.
# Run inside the lab VM, from ~/deadringer, as: sudo bash experiments/curing_record.sh
#
# Before running, build three servers in ~/curing (edit the command list in pkg/server.go, `make`, copy):
#   build/server-shadow    ReadFile{Id: "read shadow",   Path: "/etc/shadow"}      the attack
#   build/server-hostname  ReadFile{Id: "read hostname", Path: "/etc/hostname"}    same actions, harmless file
#   build/server-empty     no commands                                             same program, no action
# Then write PROTOCOL.md (your hypothesis) and run: sha256sum PROTOCOL.md > PROTOCOL.sha256
set -euo pipefail
CURING=/home/lab/curing
OUT=results/curing_proper
RUNS_PER_BLOCK=5 BLOCKS=4                 # 4 x 5 = 20 runs per condition, conditions interleaved
[ -e "$OUT/recordings" ] && { echo "$OUT exists: a run is never overwritten"; exit 1; }
[ -f PROTOCOL.sha256 ] || { echo "write PROTOCOL.md and its hash first"; exit 1; }
for c in shadow hostname empty; do [ -x "$CURING/build/server-$c" ] || { echo "missing build/server-$c"; exit 1; }; done
if ss -ltn | grep -q ':8888 '; then
  echo "port 8888 is already in use (an old server?): stop it first, e.g. sudo ss -ltnp | grep 8888"; exit 1
fi
mkdir -p "$OUT/recordings" "$OUT/server_logs"
cp PROTOCOL.md PROTOCOL.sha256 "$OUT/"
echo "condition,run,file,server_log" > "$OUT/runs.csv"

n=0
for b in $(seq "$BLOCKS"); do
  for c in shadow hostname empty; do
    log="$OUT/server_logs/$c-block$b.log"
    (cd "$CURING" && exec "./build/server-$c") > "$log" 2>&1 &
    srv=$!
    sleep 2
    if ! kill -0 "$srv" 2>/dev/null || grep -q ERROR "$log"; then
      echo "server-$c did not start, see $log"; cat "$log"; exit 1
    fi
    for i in $(seq "$RUNS_PER_BLOCK"); do
      n=$((n + 1))
      f="$OUT/recordings/$c-$(printf %02d "$n").json"
      .venv/bin/python -m deadringer run -o "$f" -- timeout 6 bash -c "cd $CURING && ./build/client" > /dev/null 2>&1 || true
      echo "$c,$n,$f,$log" >> "$OUT/runs.csv"
      echo "$c run $n saved"
      sleep 1
    done
    kill "$srv"; wait "$srv" 2>/dev/null || true
    grep -q "GetCommands" "$log" || { echo "no client reached server-$c, see $log"; exit 1; }
    if [ "$c" != empty ] && ! grep -q "Received result" "$log"; then
      echo "server-$c got no result back, see $log"; exit 1
    fi
  done
done
sha256sum "$OUT"/recordings/*.json "$OUT"/server_logs/*.log > "$OUT/SHA256SUMS"
chown -R "${SUDO_USER:-lab}" "$OUT"
echo "done: $n runs. Pack $OUT as curing-proper-results.zip"
