#!/usr/bin/env bash
# Normal developer and database work in a loop, for experiments/soak.py. Runs as an ordinary user.
#   soak_workload.sh WORKDIR PG_BIN PYTHON     stops when WORKDIR/stop exists
# If WORKDIR/inject exists, its line is run once, between two activities, and the file is removed.
set -u
W=$1 PG=$2 PY=$3
mkdir -p "$W"/{sock,repo/src,repo/tests,build}
Q="-h $W/sock -p 55432"
"$PG/initdb" -D "$W/pgdata" --auth=trust --encoding=UTF8 --locale=C.UTF-8 --no-instructions >/dev/null || exit 1
# A plain child of this shell: started with pg_ctl it would leave the process tree and not be watched.
"$PG/postgres" -D "$W/pgdata" -k "$W/sock" -p 55432 -c listen_addresses= >"$W/pg.log" 2>&1 &
SERVER=$!
trap 'kill -INT $SERVER; wait $SERVER' EXIT
for _ in $(seq 120); do "$PG/pg_isready" $Q -q && break; sleep 0.5; done
"$PG/createdb" $Q work && "$PG/pgbench" $Q -i -s 2 work >/dev/null 2>&1 || exit 1
"$PG/psql" $Q -d work -q -c "CREATE TABLE ev (id serial primary key, cycle int, part text, ms float8)"
cd "$W/repo" || exit 1
git init -q . && git config user.email soak@localhost && git config user.name soak
printf 'double mean(const double *x, int n);\n' > src/stats.h
printf '#include "stats.h"\ndouble mean(const double *x, int n) { double s = 0; for (int i = 0; i < n; i++) s += x[i]; return s / n; }\n' > src/stats.c
printf '#include <stdio.h>\n#include "stats.h"\nint main(void) { double x[100]; for (int i = 0; i < 100; i++) x[i] = i; printf("%%f\\n", mean(x, 100)); return 0; }\n' > src/main.c
printf 'import json\n\ndef test_roundtrip(tmp_path):\n    p = tmp_path / "a.json"\n    p.write_text(json.dumps(list(range(50))))\n    assert json.loads(p.read_text())[-1] == 49\n' > tests/test_a.py
git add -A && git commit -q -m start
touch "$W/ready"

n=0
while [ ! -e "$W/stop" ]; do
    if [ -s "$W/inject" ]; then
        line=$(cat "$W/inject"); rm -f "$W/inject"
        eval "$line"
    fi
    n=$((n + 1))
    case $((n % 5)) in
    0)  echo "/* $n */" >> src/main.c
        git status -s; git diff; git add -A; git commit -q -m "change $n"; git log -n 5 --stat; grep -rn mean src; find . -maxdepth 3 -type f ;;
    1)  gcc -O2 src/stats.c src/main.c -o "$W/build/a" && "$W/build/a"
        clang -O0 -g src/stats.c src/main.c -o "$W/build/b" && "$W/build/b" ;;
    2)  "$PG/pgbench" $Q -c 2 -j 2 -t 25 work
        "$PG/psql" $Q -d work -c "INSERT INTO ev (cycle, part, ms) SELECT $n, 'p' || g % 6, g * 1.4 FROM generate_series(1, 120) g" \
            -c "SELECT part, count(*), avg(ms) FROM ev GROUP BY part"
        [ $((n % 15)) -eq 2 ] && "$PG/pg_dump" $Q work | gzip > "$W/dump.gz" ;;
    3)  "$PY" -m pytest -q -p no:cacheprovider tests
        "$PY" -c "import numpy as np; from scipy import stats; r = np.random.default_rng($n); np.savetxt('$W/x.csv', r.normal(size=500)); print(stats.ks_2samp(r.normal(size=500), r.normal(size=500)))" ;;
    4)  tar -czf "$W/repo.tgz" -C "$W" repo && sha256sum "$W/repo.tgz"
        mkdir -p "$W/un" && tar -xzf "$W/repo.tgz" -C "$W/un"; rm -rf "$W/un" ;;
    esac >/dev/null 2>&1
    sleep 1
done
