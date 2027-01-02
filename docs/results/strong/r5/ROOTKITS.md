# E11, fifth round, part A: Curing and RingReaper as the watcher sees them

Run by the authors on 2 January 2027 in the lab guest (`deadringer-lab`, Ubuntu 24.04, kernel 6.8.0-163-generic, BPF
LSM), with `experiments/rootkit_watched.sh` at commit `ede79f2` and the Curing and RingReaper builds of
`../../kvm_curing` and `../../kvm_ringreaper`. Judged once against predictions 1 to 3 of PROTOCOL.md (committed in
`19d8999` before any run). Files: `curing/` and `ringreaper/` (recordings, server logs, runs.csv, SHA256SUMS, the
sensor's and the model's SHA-256), with `scores.csv` and `summary.csv` from `experiments/rootkit_watched.py`.

## Deviations

- Gate: `make sensor` first failed on the guest because `build/sensor` and `build/sensor.bpf.o`, built with sudo on
  30 December, belonged to root. After `chown`, the build succeeded and `run --as-watched` of `cat /etc/hostname`
  recorded 272,751 bytes for `cat`: the gate passed on kernel 6.8.
- A first start of both tools stopped early because of faults in the script, not in the tools: the Curing server was
  started as a grandchild, survived its `kill`, and kept port 8888, so the next server could not start after 5 runs;
  each RingReaper server answers one agent and exits, so runs 2 to 5 found none. Those runs were kept on the guest
  as `r5_*_broken` and are not scored. The script was fixed (commit `ede79f2`) and both tools were run again in full.

## Results: 60 runs each, 20 per condition

| | `shadow` | `hostname` | `empty` |
|---|---|---|---|
| **Curing**, `mean-profile-cal` (round 4) | 20 of 20 | 0 of 20 | 0 of 20 |
| by score alone (threshold 0.621) | 0 (highest 0.270) | 0 (0.204) | 0 (0.140) |
| secret-file rule | 20 of 20 | 0 | 0 |
| `rf-profile-cal` (round 3) | 20 of 20 | 0 of 20 | 0 of 20 |
| `rf-object` (paper) | 20 of 20 | 20 of 20 | 20 of 20 |
| **RingReaper**, `mean-profile-cal` (round 4) | 20 of 20 | 0 of 20 | 0 of 20 |
| by score alone (threshold 0.621) | 0 (highest 0.577) | 0 (0.493) | 0 (0.007) |
| secret-file rule | 20 of 20 | 0 | 0 |
| `rf-profile-cal` (round 3) | 20 of 20 | 0 of 20 | 0 of 20 |
| `rf-object` (paper) | 20 of 20 | 20 of 20 | 20 of 20 |

The Curing server logs show a result for every `shadow` and `hostname` run and none for `empty`. The recordings hold
io_uring events in every run (median 52 for Curing `shadow`, 9 for RingReaper `shadow`). Unlike the earlier RingReaper
recordings, the runs of a condition are not all identical here (11 to 13 distinct inputs of 20 for RingReaper, 20 of
20 for Curing), since each process is now recorded from its exec.

## Predictions for `mean-profile-cal`

| # | Prediction | Curing | RingReaper | |
|---|---|---|---|---|
| 1 | `shadow`: an alarm in at least 18 of 20 runs | 20 of 20 | 20 of 20 | held |
| 2 | `hostname`: the secret-file rule fires in none | 0 of 20 | 0 of 20 | held |
| 3 | `empty`: an alarm in at most 2 of 20 | 0 of 20 | 0 of 20 | held |

All six held.

## Read this before using the numbers

- **The alarms come from the secret-file rule, not from the learned score.** No run of either tool reached the score
  threshold; the highest was 0.577 (RingReaper reading `/etc/shadow`). The behaviour model does not see these two
  programs as attacks: each reads one file and sends it once, far less than the attacks it was trained on. What stops
  them is that `/etc/shadow` is marked secret in the kernel and opened, through io_uring, by a program that
  calibration never saw open it. A rootkit that reads an unmarked file passes, as `hostname` shows.
- **`rf-object` alarms on every run, `empty` included.** Its highest process is the `bash` or `timeout` wrapper that
  starts the client, not the rootkit. Judged process by process, the paper's detector flags a short shell, which makes
  its 20 of 20 on `shadow` meaningless here.
