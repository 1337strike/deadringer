#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
PG_BIN="/usr/lib/postgresql/18/bin"
WORK="/tmp/soak_work"
SOAK_DIR="/home/ubuntu/deadringer-soak"
ACT_LOG="$SOAK_DIR/logs/soak_activity.jsonl"
POS_LOG="$SOAK_DIR/logs/posctrl_injections.jsonl"

rm -rf "$WORK"
mkdir -p "$WORK/pgsock" "$WORK/devrepo/src" "$WORK/devrepo/tests" "$WORK/build" "$WORK/plots" "$SOAK_DIR/logs"

cleanup() {
  "$PG_BIN/pg_ctl" -D "$WORK/pgdata" -m fast stop >/dev/null 2>&1 || true
}
trap cleanup EXIT

# 1. Start private PostgreSQL 18 cluster inside this watched process tree
"$PG_BIN/initdb" -D "$WORK/pgdata" --auth=trust --encoding=UTF8 --locale=C.UTF-8 --no-instructions >/dev/null
"$PG_BIN/pg_ctl" -D "$WORK/pgdata" -l "$WORK/pg.log" -o "-k $WORK/pgsock -p 55432 -c listen_addresses=127.0.0.1" start >/dev/null
"$PG_BIN/createdb" -h 127.0.0.1 -p 55432 workdb
"$PG_BIN/pgbench" -h 127.0.0.1 -p 55432 -i -s 2 workdb >/dev/null 2>&1
"$PG_BIN/psql" -h 127.0.0.1 -p 55432 -d workdb -q <<SQL
CREATE TABLE dev_events (
  id SERIAL PRIMARY KEY,
  cycle INT NOT NULL,
  component TEXT NOT NULL,
  latency_ms DOUBLE PRECISION NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX idx_dev_events_comp ON dev_events(component);
SQL

# 2. Initialize developer git repository with multi-file C + Python + pytest project
cd "$WORK/devrepo"
git init -q
git config user.email "dev@deadringer.local"
git config user.name "Developer Soak"

cat > src/stats.h <<CH
#ifndef STATS_H
#define STATS_H
double compute_mean(const double *xs, int n);
double compute_var(const double *xs, int n);
#endif
CH

cat > src/stats.c <<CC
#include "stats.h"
double compute_mean(const double *xs, int n) {
    double s = 0.0;
    for (int i = 0; i < n; i++) s += xs[i];
    return n > 0 ? s / n : 0.0;
}
double compute_var(const double *xs, int n) {
    double m = compute_mean(xs, n), s = 0.0;
    for (int i = 0; i < n; i++) { double d = xs[i] - m; s += d * d; }
    return n > 1 ? s / (n - 1) : 0.0;
}
CC

cat > src/main.c <<CM
#include <stdio.h>
#include <stdlib.h>
#include "stats.h"
int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    double *buf = malloc(sizeof(double) * n);
    for (int i = 0; i < n; i++) buf[i] = (i % 97) * 1.25;
    printf("mean=%.4f var=%.4f\n", compute_mean(buf, n), compute_var(buf, n));
    free(buf);
    return 0;
}
CM

cat > tests/test_math_utils.py <<TP
import json
import math

def test_summary_stats():
    xs = [i * 0.5 for i in range(200)]
    m = sum(xs) / len(xs)
    assert math.isclose(m, 49.75)

def test_json_roundtrip(tmp_path):
    p = tmp_path / "sample.json"
    payload = {"items": list(range(50)), "ok": True}
    p.write_text(json.dumps(payload))
    assert json.loads(p.read_text())["ok"] is True

def test_sorting_stability():
    rows = [(i % 7, i) for i in range(300)]
    assert sorted(rows)[0] == (0, 0)
TP

git add -A
git commit -q -m "Initial project skeleton"

touch "$WORK/ready.flag"

log_act() {
  local cycle=$1 name=$2 t0=$3 t1=$4
  printf '{"cycle":%d,"activity":"%s","t_start":%s,"t_end":%s}\n' "$cycle" "$name" "$t0" "$t1" >> "$ACT_LOG"
}

cycle=0
posctrl_ran=0
while [ ! -f "$WORK/stop.flag" ]; do
  # Check if post-soak positive-control trigger has been requested
  if [ -f "$WORK/run_posctrl_trigger" ] && [ "$posctrl_ran" -eq 0 ]; then
    posctrl_ran=1
    cd "$SOAK_DIR"
    for p in syscall uring uringq sqpoll; do
      for spec in "benign:1600000" "attack:1600001" "attack:1600002"; do
        IFS=: read -r lbl sd <<< "$spec"
        t0=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
        "$SOAK_DIR/.venv/bin/python" -m deadringer simulate "$p" "$lbl" --seed "$sd" >/dev/null
        t1=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
        printf '{"path":"%s","label":"%s","seed":%d,"t_start":%s,"t_end":%s}\n' "$p" "$lbl" "$sd" "$t0" "$t1" >> "$POS_LOG"
        sleep 11
      done
    done
    touch "$WORK/posctrl_done.flag"
  fi

  cycle=$((cycle + 1))
  mod=$((cycle % 5))

  if [ "$mod" -eq 1 ]; then
    t0=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    cd "$WORK/devrepo"
    printf "/* cycle %d note */\n" "$cycle" >> src/main.c
    git status -s >/dev/null
    git diff src/main.c >/dev/null
    git add src/main.c
    git commit -q -m "Update cycle $cycle"
    git log -n 5 --stat >/dev/null
    grep -rn "compute_" src/ >/dev/null
    find "$WORK/devrepo" -maxdepth 3 -type f | wc -l >/dev/null
    t1=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    log_act "$cycle" "git_cli" "$t0" "$t1"
    sleep 0.9

  elif [ "$mod" -eq 2 ]; then
    t0=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    cd "$WORK/devrepo"
    gcc -O2 -Wall src/stats.c src/main.c -o "$WORK/build/app_gcc"
    clang -O0 -g src/stats.c src/main.c -o "$WORK/build/app_clang"
    "$WORK/build/app_gcc" 5000 >/dev/null
    "$WORK/build/app_clang" 3000 >/dev/null
    t1=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    log_act "$cycle" "c_compile_gcc_clang" "$t0" "$t1"
    sleep 0.9

  elif [ "$mod" -eq 3 ]; then
    t0=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    "$PG_BIN/pgbench" -h 127.0.0.1 -p 55432 -c 2 -j 2 -t 25 workdb >/dev/null 2>&1
    "$PG_BIN/psql" -h 127.0.0.1 -p 55432 -d workdb -q <<SQL
INSERT INTO dev_events (cycle, component, latency_ms)
SELECT $cycle, 'svc_' || (g % 6), (g * 1.37) FROM generate_series(1, 120) AS g;
SELECT component, count(*), avg(latency_ms) FROM dev_events GROUP BY component;
ANALYZE dev_events;
SQL
    if [ $((cycle % 15)) -eq 3 ]; then
      "$PG_BIN/pg_dump" -h 127.0.0.1 -p 55432 workdb | gzip -c > "$WORK/pg_backup.sql.gz"
    fi
    t1=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    log_act "$cycle" "postgresql_sql_pgbench" "$t0" "$t1"
    sleep 0.9

  elif [ "$mod" -eq 4 ]; then
    t0=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    cd "$WORK/devrepo"
    /usr/bin/python3 -m pytest -q tests/test_math_utils.py >/dev/null
    /usr/bin/python3 - <<PY >/dev/null
import json
import numpy as np
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

rng = np.random.default_rng($cycle)
a = rng.normal(loc=10.0, scale=2.5, size=1500)
b = rng.normal(loc=10.4, scale=2.5, size=1500)
res = stats.ks_2samp(a, b)
with open("$WORK/stats_latest.json", "w") as f:
    json.dump({"cycle": $cycle, "stat": float(res.statistic), "p": float(res.pvalue)}, f)
fig, ax = plt.subplots(figsize=(4, 2.5))
ax.hist(a, bins=25, alpha=0.6)
fig.savefig("$WORK/plots/latest.png")
plt.close(fig)
PY
    t1=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    log_act "$cycle" "python_pytest_scipy_matplotlib" "$t0" "$t1"
    sleep 0.9

  else
    t0=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    tar -czf "$WORK/repo_backup.tar.gz" -C "$WORK/devrepo" .
    sha256sum "$WORK/repo_backup.tar.gz" > "$WORK/repo_backup.sha256"
    mkdir -p "$WORK/unpack_check"
    tar -xzf "$WORK/repo_backup.tar.gz" -C "$WORK/unpack_check"
    rm -rf "$WORK/unpack_check"
    t1=$(python3 -c "import time; print(f\"{time.time():.3f}\")")
    log_act "$cycle" "tar_gzip_sha256" "$t0" "$t1"
    sleep 1.0
  fi
done
