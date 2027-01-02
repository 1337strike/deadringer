#!/usr/bin/env bash
# Round 7 of E11: calibrate a model's threshold on the host it will guard. Round 6 found that a threshold calibrated
# on one machine does not travel: on the busy host the laptop's threshold let 75% to 90% of benign scripts alarm.
#
#   bash experiments/r7_calibrate_host.sh MODEL OUT FIRST_SEED
#
# Records 60 seeds of benign scripts on all four paths (240, as round 6's calibration) on this host, then sets the
# threshold at 5% of them (deadringer calibrate --fpr 0.05), and one to kill at, 1% of them at 33%, 66% or the
# end of their events (--kill-fpr 0.01). OUT is the calibrated model; OUT.calibration.jsonl.gz the
# recordings, OUT.calibration.log what calibrate said. Nothing else on the host changes.
set -euo pipefail
cd "$(dirname "$0")/.."
MODEL=${1:?model} OUT=${2:?out} SEED=${3:?first seed}
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
make >/dev/null && make sensor >/dev/null
mkdir -p "$(dirname "$OUT")"
rec="$OUT.calibration.jsonl.gz"
if [ ! -s "$rec" ]; then
  sudo "$PY" -W ignore experiments/adaptive.py record --from-exec --sizes --mmap --truncate --stage calibration \
    --n-train 0 --levels none --benign-only -n 60 --first-seed "$SEED" -o "$rec.part" > "$OUT.record.log" 2>&1 \
    || { echo "FAILED, the end of $OUT.record.log:"; tail -25 "$OUT.record.log"; exit 1; }
  sudo chown "$(id -u):$(id -g)" "$rec.part" "$OUT.record.log"
  mv "$rec.part" "$rec"
fi
"$PY" -W ignore -m deadringer calibrate -m "$MODEL" --data "$rec" --fpr 0.05 --kill-fpr 0.01 -o "$OUT" | tee "$OUT.calibration.log"
sha256sum "$rec" "$OUT" | tee -a "$OUT.calibration.log"
