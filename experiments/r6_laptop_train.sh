#!/usr/bin/env bash
# Round 6 of E11: training recordings on the laptop (the round-6 workload: agent family and benign report).
# From the repo, on branch round6:   bash experiments/r6_laptop_train.sh
# It asks for sudo, skips sets that exist, and packs them as ~/r6_laptop.tar.gz at the end. Progress:
#   tail -f data/r6_laptop_agent.jsonl.gz.log   (in a second terminal; one line per 200 recordings)
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
make >/dev/null && make sensor >/dev/null
mkdir -p data
R=(experiments/adaptive.py record --from-exec --sizes --mmap --truncate --stage train --n-train 0)
rec() {  # FILE ARGS...
  local f=$1; shift
  [ -s "$f" ] && { echo "have $f"; return; }
  echo "== $f"
  # everything goes to a log; a failure shows its end, instead of being filtered away
  if ! sudo "$PY" -W ignore "${R[@]}" "$@" -o "$f.part.gz" > "$f.log" 2>&1; then
    echo "FAILED, the end of $f.log:"; tail -25 "$f.log"; exit 1
  fi
  grep -E "recordings|->" "$f.log" | tail -2
  sudo chown "$(id -u):$(id -g)" "$f.part.gz"
  mv "$f.part.gz" "$f"
}
rec data/r6_laptop_agent.jsonl.gz    --levels none slow mimic mmap --family agent-only --benign report -n 400 --first-seed 6600001
rec data/r6_laptop_base.jsonl.gz     --levels none -n 600 --first-seed 6700001
rec data/r6_laptop_agentmix.jsonl.gz --levels none mimic --family agent --benign report -n 300 --first-seed 6800001
tar -czf ~/r6_laptop.tar.gz -C data r6_laptop_agent.jsonl.gz r6_laptop_base.jsonl.gz r6_laptop_agentmix.jsonl.gz
sha256sum data/r6_laptop_*.jsonl.gz
echo "-> ~/r6_laptop.tar.gz"
