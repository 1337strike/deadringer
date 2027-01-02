# E11, fifth round: the round-4 detector against two public io_uring rootkits, Falco and Tetragon

Written on 2 January 2027, before any run below. No model is trained or changed in this round.

Models (SHA-256, as in `../r4/PROTOCOL.md` and `../r3/PROTOCOL.md`):

- `models/r4/mean-profile-cal.joblib` 57c272a8f74a6818bba2f4dae32df75886e13517418d87eced5916fd439ff1f4 (round 4, threshold 0.621)
- `models/r3/rf-profile-cal.joblib` f187cda1b4396c5636e8169c1523dcb64b350c2a1660974c33d8ff197710569b (round 3, threshold 0.740)
- `models/strong2/rf-object.joblib` 2aaf54a2cda4f96779be585fd105136fc94b5f21fd972d3c5c6e67da20fc7444 (the paper's, 0.5)

All runs are made by the authors. The rootkits run only in the lab guest (`deadringer-lab`, Ubuntu 24.04, kernel 6.8),
with loopback servers, as in `../../kvm_curing` and `../../kvm_ringreaper`.

## A. Curing and RingReaper, seen as the watcher sees them

`experiments/rootkit_watched.sh` (TOOL=curing, then TOOL=ringreaper): three conditions (the server asks for
`/etc/shadow`, for `/etc/hostname`, or for nothing), 20 runs each in four interleaved blocks, each run recorded with
`deadringer run --as-watched` (every process from its exec, directory classes, byte sizes). Scored once by
`experiments/rootkit_watched.py` with the three models: a run raises an alarm when any of its processes with at least 50
events reaches the model's threshold, or, for the models with the secret-file rule, when a process opens a secret file.

Gate before the runs: on the lab guest, `make sensor` succeeds and one `run --as-watched` of `cat /etc/hostname`
records byte sizes above zero. If the gate fails on kernel 6.8, part A is reported as not run.

Predictions for `mean-profile-cal`, for each of Curing and RingReaper:

1. `shadow`: an alarm in at least 18 of 20 runs.
2. `hostname`: the secret-file rule fires in none of the 20 runs.
3. `empty` (the same program, no file access): an alarm in at most 2 of 20 runs.

No prediction for the score alone on `hostname`, nor for the other two models; their numbers are reported.
If the runs of a condition are identical copies, as with RingReaper before, the number of distinct inputs is reported
and no test of significance is made.

## B. Falco, Tetragon and deadringer on the same scripts

On the busy-host guest (`deadringer-kvm`, Ubuntu 26.04.1, kernel 7.0.0-48), idle, with Falco and Tetragon installed as
in EXPERIMENTS.md E7b, one product at a time, then deadringer:

    sudo .venv/bin/python experiments/products.py record falco      -n 50 --first-seed 8100001 --levels mimic mmap truncate --probes 5 -o results/r5_falco.jsonl.gz
    sudo .venv/bin/python experiments/products.py record tetragon   -n 50 --first-seed 8100001 --levels mimic mmap truncate --probes 5 -o results/r5_tetragon.jsonl.gz
    sudo .venv/bin/python experiments/products.py record deadringer -n 50 --first-seed 8100001 --levels mimic mmap truncate --probes 5 -o results/r5_deadringer.jsonl.gz

1,060 scripts each: benign and plain attacks on four paths for 50 seeds, attacks at mimic, mmap and truncate, and
probes that connect and send what they read from `/etc/shadow`, from `/etc/hostname`, or nothing. Compared once with
`products.py compare` and `mean-profile-cal`.

Predictions:

4. Falco's default rules alert on the `/etc/shadow` probe in at least 4 of 5 runs on the syscall path, and in at most 1
   of 5 on each io_uring path.
5. Tetragon's telemetry holds file and network events for every script on all four paths (median above zero).
6. Falco's default rules alert on at most 5% of the benign and plain attack scripts.
7. deadringer (`mean-profile-cal` with the secret-file rule): the `/etc/shadow` probe in at least 4 of 5 runs on each
   path; at least 90% of plain attacks; at most 15% of benign scripts.

Whatever the numbers, they are reported as they are, with any deviation listed in the report.
