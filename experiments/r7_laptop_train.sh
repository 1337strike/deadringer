#!/usr/bin/env bash
# Round 7 of E11: more training data on the laptop, mostly the disguised attacks that round 6 missed (beacon, exfil
# and rewrite at mimic and both). From the repo, on branch round7:   bash experiments/r7_laptop_train.sh
# Packs them as ~/r7_laptop.tar.gz. Progress: tail -f data/r7_laptop_*.log (a second terminal).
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
  if ! sudo "$PY" -W ignore "${R[@]}" "$@" -o "$f.part.gz" > "$f.log" 2>&1; then
    echo "FAILED, the end of $f.log:"; tail -25 "$f.log"; exit 1
  fi
  grep -E "recordings|->" "$f.log" | tail -2
  sudo chown "$(id -u):$(id -g)" "$f.part.gz" "$f.log"
  mv "$f.part.gz" "$f"
}
rec data/r7_laptop_beacon.jsonl.gz  --levels none mimic both --family beacon  -n 150 --first-seed 6510001
rec data/r7_laptop_exfil.jsonl.gz   --levels none mimic both --family exfil   -n 150 --first-seed 6520001
rec data/r7_laptop_rewrite.jsonl.gz --levels none mimic both --family rewrite -n 150 --first-seed 6530001
rec data/r7_laptop_mixed.jsonl.gz   --levels mimic both --benign report -n 200 --first-seed 6540001
tar -czf ~/r7_laptop.tar.gz -C data r7_laptop_beacon.jsonl.gz r7_laptop_exfil.jsonl.gz r7_laptop_rewrite.jsonl.gz r7_laptop_mixed.jsonl.gz
sha256sum data/r7_laptop_*.jsonl.gz
echo "-> ~/r7_laptop.tar.gz"
