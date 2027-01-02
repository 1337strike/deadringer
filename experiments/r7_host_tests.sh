#!/usr/bin/env bash
# Round 7 of E11: every test of one host, after docs/results/strong/r7/PROTOCOL.md is pushed. Run from the repo (or
# a copy of round7) on that host, with models/r7/detector-uncal.joblib in place:
#
#   bash experiments/r7_host_tests.sh laptop     the laptop: refusal, calibration, test recordings
#   bash experiments/r7_host_tests.sh lab        the lab VM: refusal, calibration, Curing and RingReaper
#   bash experiments/r7_host_tests.sh guest      the busy-host guest: refusal, calibration, products, then the soak
#
# Each part is skipped if its result is there, so a stopped run can be started again. Packs ~/r7_HOST.tar.gz.
set -euo pipefail
cd "$(dirname "$0")/.."
HOST=${1:?laptop, lab or guest}
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
UNCAL=models/r7/detector-uncal.joblib
M=models/r7/$HOST.joblib
OUT=results/r7_$HOST
[ -s "$UNCAL" ] || { echo "missing $UNCAL"; exit 1; }
make >/dev/null && make sensor >/dev/null
mkdir -p "$OUT"
sha256sum "$UNCAL" > "$OUT/model.sha256"
uname -r > "$OUT/kernel"

echo "== refusal in the kernel"
[ -s "$OUT/enforce_check.txt" ] || sudo "$PY" experiments/enforce_check.py > "$OUT/enforce_check.txt" 2>&1 || true
grep -v "^ok" "$OUT/enforce_check.txt" | tail -5

case $HOST in laptop) SEED=6961001 ;; lab) SEED=6962001 ;; guest) SEED=6963001 ;; *) echo "laptop, lab or guest"; exit 1 ;; esac
echo "== calibration on this host"
[ -s "$M" ] || bash experiments/r7_calibrate_host.sh "$UNCAL" "$M" "$SEED"
cp "$M.calibration.log" "$OUT/" 2>/dev/null || true
sha256sum "$M" >> "$OUT/model.sha256"

rec() {  # FILE COMMAND...
  local f=$1; shift
  [ -s "$f" ] && { echo "have $f"; return; }
  echo "== $f"
  if ! sudo "$PY" -W ignore "$@" -o "$f.part" > "$f.log" 2>&1; then
    echo "FAILED, the end of $f.log:"; tail -25 "$f.log"; exit 1
  fi
  grep -E "recordings|->" "$f.log" | tail -2
  sudo chown "$(id -u):$(id -g)" "$f.part" "$f.log"
  mv "$f.part" "$f"
}
R=(experiments/adaptive.py record --from-exec --sizes --mmap --truncate --n-train 0 --stage test)

case $HOST in
laptop)
  rec "$OUT/test_agent.jsonl.gz"    "${R[@]}" --levels none slow mimic mmap --family agent-only --benign report -n 100 --first-seed 6911001
  rec "$OUT/test_agentmix.jsonl.gz" "${R[@]}" --levels none mimic --family agent --benign report -n 60 --first-seed 6921001
  rec "$OUT/test_adapt.jsonl.gz"    "${R[@]}" --levels none slow mimic both mmap -n 100 --first-seed 6931001
  rec "$OUT/test_trunc.jsonl.gz"    "${R[@]}" --levels none truncate -n 40 --first-seed 6941001
  rec "$OUT/test_ordinary.jsonl.gz" experiments/ordinary.py --sizes --group test -n 8 --first-seed 7301
  ;;
lab)
  for tool in curing ringreaper; do
    conds="shadow hostname document empty"; [ $tool = curing ] && [ ! -x "$HOME/curing/build/server-document" ] && conds="shadow hostname empty"
    for mode in "none none" "watched kill"; do
      set -- $mode
      d=results/r7_${tool}_$1_$2
      [ -s "$d/runs.csv" ] && [ "$(wc -l < "$d/runs.csv")" -gt 60 ] && { echo "have $d"; continue; }
      sudo TOOL=$tool MODEL="$M" ENFORCE=$1 RESPOND=$2 CONDS="$conds" bash experiments/rootkit_watched_r7.sh
      # the servers log a preview of what they got: never keep the text of /etc/shadow
      sudo find "$d/server_logs" -name '*.log' -exec sed -i -E 's/output="root:[^"]*"/output="[redacted: \/etc\/shadow]"/' {} +
      sudo mv "$d" "$OUT/"
    done
  done
  ;;
guest)
  A=(--first-seed 8200001 -n 50 --levels mimic mmap truncate --probes 5)
  if [ ! -s "$OUT/products_falco.jsonl.gz" ]; then
    sudo systemctl stop tetragon 2>/dev/null || true
    rec "$OUT/products_falco.jsonl.gz" experiments/products.py record falco "${A[@]}"
    # the Falco log of this recording (the newest of products.py's folders), to join its alerts again if need be
    sudo sh -c 'cp "$(ls -td /tmp/deadringer-falco.* | head -1)/falco.jsonl" "$0"' "$OUT/falco_log.jsonl"
    sudo chown "$(id -u):$(id -g)" "$OUT/falco_log.jsonl"
  fi
  if [ ! -s "$OUT/products_tetragon.jsonl.gz" ]; then
    sudo systemctl start tetragon
    rec "$OUT/products_tetragon.jsonl.gz" experiments/products.py record tetragon "${A[@]}"
    sudo systemctl stop tetragon
  fi
  rec "$OUT/products_deadringer.jsonl.gz" experiments/products.py record deadringer "${A[@]}"
  if [ ! -s "$OUT/soak/summary.json" ]; then
    echo "== the soak: about 3.5 hours"
    sudo "$PY" -W ignore experiments/soak.py --per-process "$M" -o "$OUT/soak" --user "$(id -un)" --hours 2 --windows 240 \
      --scripts 10 --levels mimic mmap truncate --probes 5 --first-seed 8980001 2>&1 | tee "$OUT/soak.txt"
    sudo chown -R "$(id -u):$(id -g)" "$OUT/soak"
    rm -f "$OUT"/soak/*.joblib
  fi
  ;;
esac
cp "$M" "$OUT/" 2>/dev/null || true
tar -czf ~/r7_$HOST.tar.gz -C results "r7_$HOST"
echo "-> ~/r7_$HOST.tar.gz"
