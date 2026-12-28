#!/usr/bin/env bash
# Everything the paper still needs from the laptop, in one go. Steps whose output exists are
# skipped, so run it again after an interruption. Recording asks for sudo; nothing is pushed.
#
#   ./laptop.sh            record what is missing, train, score, build the tables
#   ./laptop.sh score      the same without recording anything (no sudo)
#
# PY picks the Python (default: .venv/bin/python, else python3).
set -euo pipefail
cd "$(dirname "$0")"
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
MODE=${1:-all}
OUT=docs/results/laptop
D=data
mkdir -p "$OUT" models/syscall models/all models/dir models/hooks

# The run takes long, and a branch switched meanwhile would mix two versions of the code.
code() { cat laptop.sh deadringer/*.py experiments/*.py src/*.c src/*.h src/bpf/*.c Makefile | sha256sum; }
CODE=$(code)
same_code() {
    [ "$(code)" = "$CODE" ] && return
    echo "The code changed while this was running (another branch?). Check out the right one and start again."
    exit 1
}
say() { printf '\n== %s\n' "$*"; }
have() { [ -s "$1" ]; }
# record FILE COMMAND...   run COMMAND as root unless FILE exists; the last argument pair is "-o FILE"
record() {
    local f=$1; shift
    if have "$f"; then return; fi
    if [ "$MODE" = score ]; then echo "missing, not recorded: $f"; return; fi
    same_code
    say "record $f"
    sudo "$PY" "$@" -o "$f.part.gz"
    sudo chown "$(id -u):$(id -g)" "$f.part.gz"
    mv "$f.part.gz" "$f"
}
# score RESULT INPUT... -- COMMAND...   run COMMAND unless RESULT exists or an INPUT is missing
score() {
    local r=$1 f; shift
    local need=()
    while [ "$1" != -- ]; do need+=("$1"); shift; done; shift
    if have "$r"; then return; fi
    for f in "${need[@]}"; do have "$f" || { echo "skipped $r: no $f"; return; }; done
    same_code
    say "$r"
    "$PY" "$@"
}
train() { # MODEL DETECTOR VIEW PATHS DATA...
    local m=$1 d=$2 v=$3 p=$4 f; shift 4
    if have "$m"; then return; fi
    for f in "$@"; do have "$f" || { echo "skipped $m: no $f"; return; }; done
    same_code
    "$PY" -m deadringer train "$@" --detector "$d" --view "$v" --paths "$p" -o "$m" | tail -1
}

make
if [ "$MODE" != score ]; then
    make sensor
    "$PY" -m deadringer check
fi

# ---- recordings
record $D/laptop_train.jsonl.gz -m deadringer collect -n 1000 --first-seed 50001
record $D/laptop_test.jsonl.gz -m deadringer collect -n 500 --first-seed 60001
# live windows: 300 scripts, one background program per file, about 110 minutes
if ! have $D/laptop_watch_big.jsonl.gz; then
    i=2
    for b in none fio-psync fio-uring; do
        record $D/laptop_watch_big_$b.jsonl.gz experiments/watch_eval.py record -n 50 --n-cal 12 --backgrounds $b \
            --first-seed 8${i}0001 --cal-seed 7${i}0001
        i=$((i + 1))
    done
    if have $D/laptop_watch_big_none.jsonl.gz && have $D/laptop_watch_big_fio-psync.jsonl.gz && have $D/laptop_watch_big_fio-uring.jsonl.gz; then
        "$PY" experiments/watch_eval.py merge $D/laptop_watch_big_{none,fio-psync,fio-uring}.jsonl.gz -o $D/laptop_watch_big.jsonl.gz
    fi
fi
record $D/laptop_adaptive.jsonl.gz experiments/adaptive.py record
record $D/laptop_train_dir.jsonl.gz -m deadringer collect -n 1000 --first-seed 70001
record $D/laptop_adaptive_dir.jsonl.gz experiments/adaptive.py record --first-seed 920001 --train-seed 970001
record $D/laptop_train_hooks.jsonl.gz -m deadringer collect -n 1000 --first-seed 80001 --mmap --truncate
record $D/laptop_mmap_blind.jsonl.gz experiments/adaptive.py record --levels none mmap --first-seed 930001 --train-seed 980001
record $D/laptop_mmap_seen.jsonl.gz experiments/adaptive.py record --levels none mmap --mmap --truncate --first-seed 930001 --train-seed 980001
record $D/laptop_truncate_blind.jsonl.gz experiments/adaptive.py record --levels none truncate --first-seed 940001 --train-seed 990001
record $D/laptop_truncate_seen.jsonl.gz experiments/adaptive.py record --levels none truncate --mmap --truncate --first-seed 940001 --train-seed 990001
if ! have $OUT/overhead_fio.json && [ "$MODE" != score ]; then
    say "overhead: leave the machine alone for about 15 minutes"
    same_code
    sudo "$PY" experiments/overhead.py --dir "$HOME" -o $OUT/overhead_fio.json
    sudo "$PY" -m deadringer bench --repeats 15 -o $OUT/overhead.json
    sudo chown -R "$(id -u):$(id -g)" $OUT
fi
for f in laptop_real laptop_real_mixed laptop_real2 laptop_real2_mixed laptop_falco laptop_tetragon; do
    have $D/$f.jsonl.gz || echo "note: $D/$f.jsonl.gz is missing (EXPERIMENTS.md, E2, E2b, E7b: needs the programs installed)"
done

# ---- the paired experiment, real programs, rules, products
T=$D/laptop_train.jsonl.gz
score $OUT/paired/summary.json $T $D/laptop_test.jsonl.gz -- -m deadringer evaluate $T --test $D/laptop_test.jsonl.gz -o $OUT/paired
score $OUT/rewrite_validation.json $D/laptop_test.jsonl.gz $D/laptop_real.jsonl.gz -- experiments/public_data.py validate \
    --pairs $D/laptop_test.jsonl.gz --real $D/laptop_real.jsonl.gz --out $OUT
score $OUT/real_programs.json $D/laptop_real.jsonl.gz -- experiments/real_programs.py analyse $D/laptop_real.jsonl.gz --out $OUT/real_programs.json
for k in "" 2; do
    score $OUT/real${k}_mixed_eval.json $T $D/laptop_real${k}_mixed.jsonl.gz -- experiments/real_programs.py evaluate \
        $D/laptop_real${k}_mixed.jsonl.gz --train $T --out $OUT/real${k}_mixed_eval.json
done
score $OUT/rules.json $T $D/laptop_test.jsonl.gz -- experiments/rules.py --train $T --test $D/laptop_test.jsonl.gz -o $OUT/rules.json
P=(); for p in falco tetragon; do have $D/laptop_$p.jsonl.gz && P+=($D/laptop_$p.jsonl.gz); done
if [ ${#P[@]} -gt 0 ]; then score $OUT/products.json "${P[@]}" -- experiments/products.py score "${P[@]}" -o $OUT/products.json; fi

# ---- live windows: every view learns from the same recordings, once per regime
R=($T); for f in laptop_real laptop_real_mixed; do have $D/$f.jsonl.gz && R+=($D/$f.jsonl.gz); done
DET="LR RF"; "$PY" -c "import xgboost" 2>/dev/null && DET="$DET XGB" || echo "note: xgboost is not installed, XGB skipped"
for r in syscall all; do
    for d in $DET; do for v in object unified syscall; do
        train "models/$r/$(echo "$d" | tr A-Z a-z)-$v.joblib" "$d" $v $r "${R[@]}"
    done; done
    score $OUT/watch_eval_$r/summary.json $D/laptop_watch_big.jsonl.gz -- experiments/watch_eval.py score \
        $D/laptop_watch_big.jsonl.gz -m models/$r/*.joblib --fpr 0.05 -o $OUT/watch_eval_$r
done
score $OUT/watch_eval_all_script/summary.json $D/laptop_watch_big.jsonl.gz -- experiments/watch_eval.py score \
    $D/laptop_watch_big.jsonl.gz -m models/all/*.joblib --fpr 0.05 --calibrate-on script -o $OUT/watch_eval_all_script

# ---- ablation: the hooks, the grouping, the order (also needs the recordings of the VM)
score $OUT/ablation.json "${R[@]}" $D/laptop_test.jsonl.gz $D/test_big.jsonl.gz $D/laptop_watch_big.jsonl.gz -- \
    experiments/ablation.py --train $T --test laptop=$D/laptop_test.jsonl.gz vm=$D/test_big.jsonl.gz \
    --more-train "${R[@]:1}" --windows $D/laptop_watch_big.jsonl.gz -o $OUT/ablation.json
if have $OUT/watch_eval_deep_fold_all/window_scores.csv; then  # with the sequence models from run_all.py
    score $OUT/live_tests.json $OUT/ablation_window_scores.csv -- experiments/live_tests.py --results $OUT
fi

score $OUT/no_counts.json "${R[@]}" $D/laptop_watch_big.jsonl.gz -- experiments/no_counts.py --train "${R[@]}" \
    --windows $D/laptop_watch_big.jsonl.gz -o $OUT/no_counts.json

# ---- adaptive attackers
score $OUT/adaptive/adaptive.json $D/laptop_adaptive.jsonl.gz $T -- experiments/adaptive.py score $D/laptop_adaptive.jsonl.gz \
    -m models/all/rf-object.joblib --retrain --train-data "${R[@]}" -o $OUT/adaptive
for v in unified object objdir; do train models/dir/rf-$v.joblib RF $v all $D/laptop_train_dir.jsonl.gz; done
score $OUT/adaptive_dir/adaptive.json $D/laptop_adaptive_dir.jsonl.gz $D/laptop_train_dir.jsonl.gz -- experiments/adaptive.py score \
    $D/laptop_adaptive_dir.jsonl.gz -m models/dir/rf-{unified,object,objdir}.joblib --retrain --against rf-unified \
    --train-data $D/laptop_train_dir.jsonl.gz -o $OUT/adaptive_dir
train models/hooks/rf-object.joblib RF object syscall $D/laptop_train_hooks.jsonl.gz
for a in mmap truncate; do
    score $OUT/${a}_blind/adaptive.json $D/laptop_${a}_blind.jsonl.gz $T -- experiments/adaptive.py score \
        $D/laptop_${a}_blind.jsonl.gz -m models/syscall/rf-object.joblib -o $OUT/${a}_blind
    score $OUT/${a}_unified/adaptive.json $D/laptop_${a}_blind.jsonl.gz $T -- experiments/adaptive.py score \
        $D/laptop_${a}_blind.jsonl.gz -m models/all/rf-unified.joblib --retrain --train-data "${R[@]}" -o $OUT/${a}_unified
    score $OUT/${a}_seen/adaptive.json $D/laptop_${a}_seen.jsonl.gz $D/laptop_train_hooks.jsonl.gz -- experiments/adaptive.py score \
        $D/laptop_${a}_seen.jsonl.gz -m models/hooks/rf-object.joblib --retrain --train-data $D/laptop_train_hooks.jsonl.gz -o $OUT/${a}_seen
done

same_code
say "tables and figures"
"$PY" experiments/paper.py --results $OUT --public docs/results -o $OUT/paper

cat <<'END'

Done. To publish the recordings and results:
    git add data/laptop_*.jsonl.gz docs/results/laptop
    git commit -m "Laptop recordings and results"
    git push
END
