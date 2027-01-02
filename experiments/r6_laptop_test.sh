#!/usr/bin/env bash
# Round 6 of E11: calibration and test recordings on the laptop. Only after docs/results/strong/r6/PROTOCOL.md is
# pushed: these seeds are used once. From the repo, on branch round6:   bash experiments/r6_laptop_test.sh
# Packs everything as ~/r6_laptop_test.tar.gz. Progress: tail -f data/r6_test_*.log (a second terminal).
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
make >/dev/null && make sensor >/dev/null
mkdir -p data
R=(experiments/adaptive.py record --from-exec --sizes --mmap --truncate --n-train 0)
run() {  # FILE COMMAND...
  local f=$1; shift
  [ -s "$f" ] && { echo "have $f"; return; }
  echo "== $f"
  if ! sudo "$PY" -W ignore "$@" -o "$f.part.gz" > "$f.log" 2>&1; then
    echo "FAILED, the end of $f.log:"; tail -25 "$f.log"; exit 1
  fi
  grep -E "recordings|->" "$f.log" | tail -2
  sudo chown "$(id -u):$(id -g)" "$f.part.gz" "$f.log"
  mv "$f.part.gz" "$f"
}
run data/r6_calibration.jsonl.gz    "${R[@]}" --stage calibration --levels none -n 60 --first-seed 6960001
run data/r6_test_agent.jsonl.gz     "${R[@]}" --stage test --levels none slow mimic mmap --family agent-only --benign report -n 100 --first-seed 6910001
run data/r6_test_agentmix.jsonl.gz  "${R[@]}" --stage test --levels none mimic --family agent --benign report -n 60 --first-seed 6920001
run data/r6_test_adapt.jsonl.gz     "${R[@]}" --stage test --levels none slow mimic both mmap -n 100 --first-seed 6930001
run data/r6_test_trunc.jsonl.gz     "${R[@]}" --stage test --levels none truncate -n 40 --first-seed 6940001
run data/r6_test_ordinary.jsonl.gz  experiments/ordinary.py --sizes --group test -n 8 --first-seed 7201
sha256sum data/r6_calibration.jsonl.gz data/r6_test_*.jsonl.gz | tee data/r6_test.sha256
tar -czf ~/r6_laptop_test.tar.gz -C data r6_calibration.jsonl.gz r6_test_agent.jsonl.gz r6_test_agentmix.jsonl.gz \
    r6_test_adapt.jsonl.gz r6_test_trunc.jsonl.gz r6_test_ordinary.jsonl.gz r6_test.sha256
echo "-> ~/r6_laptop_test.tar.gz"
