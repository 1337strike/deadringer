# Pre-Registration Protocol: Multi-Hour Normal-Work Live `watch --log` Soak Test

- **Date:** 2026-12-29 (`2026-12-29T12:13:00+07:00`)
- **Repository Version:** `deadringer` tag `v0.16.0` (commit `b81c04b`)
- **Frozen Base Model:** `models/syscall/rf-object.joblib` (SHA-256 `7f64be20fb222057e23ef9700d660ad70703a290ff5dcb1e9de6a3e43a7c263c`, trained on laptop `syscall`-path synthetic episodes + `laptop_real` + `laptop_real_mixed` only; never trained on `io_uring`, `git`, `gcc`, `clang`, `pytest`, `tar`/`gzip`, or Ubuntu 26.04 PostgreSQL; run inside guest `.venv` matching `scikit-learn==1.10.0` so pickle deserialisation matches the training version)
- **Execution Venue:** Isolated QEMU/KVM guest (`~/vm/deadringer-kvm`, Ubuntu 26.04.1 LTS, kernel `7.0.0-48-generic`, 4 vCPUs, 6144 MiB RAM, user-mode SSH `127.0.0.1:2222` only)

## 1. Objective and Pre-Registered Hypothesis

Answer the operational deployment question: *"When `deadringer watch` monitors hours of real, unseen normal developer and database work continuously, how many false alarms per hour does it produce?"*

- **Primary Hypothesis (H1 — Host-calibrated false-alarm rate):** After calibrating `models/syscall/rf-object.joblib` on 120 five-second windows (~10 minutes) of normal mixed developer and PostgreSQL work in the guest using `deadringer calibrate --windows 120 --interval 5 --fpr 0.01`, the false-alarm rate during a subsequent **2.0-hour (`7,200` seconds) continuous normal-work session** (`deadringer watch --interval 5 --min-events 50 --log soak_watch_normal.jsonl`) will be **fewer than 5 false alarms per hour (`< 5.0 alarms/h`)**.
- **Secondary Transparency Commitment (H2 — Uncalibrated baseline):** Using the raw `"score"` values recorded in `soak_watch_normal.jsonl`, we will also report the exact false-alarm rate per hour at the uncalibrated default threshold (`score >= 0.500`) and at the earlier `watch_eval_syscall` `--fpr 0.05` threshold (`score >= 0.660`), reporting all numbers verbatim even if uncalibrated or calibrated alarm rates are high.
- **Positive-Control Sanity Check (H3 — Post-soak sensitivity):** After `soak_watch_normal.jsonl` is closed and hashed, a separate ~3-minute `deadringer watch --interval 5 --log soak_watch_posctrl.jsonl` run on the same process tree with the same calibrated model (`rf-object-host.joblib`) will execute `python3 -m deadringer simulate <path> attack` across all four I/O paths (`syscall`, `uring`, `uringq`, `sqpoll`, 2 seeds per path: `1600001`, `1600002`) alongside normal work to verify whether the calibrated threshold still triggers `ALARM` on simulated attack bursts across I/O paths.

## 2. Watched Process Tree and Normal Workload Mix

A single parent shell (`WORK_PID`) is watched by `deadringer` (`sensor.attach(descendants(WORK_PID))`). All workload processes run as descendants of `WORK_PID`, cycling continuously with realistic pauses (`0.5–2.0 s`) and logging timestamped activity labels to `soak_activity.jsonl`:

1. **PostgreSQL database server & queries (`postgres`, `psql`, `pgbench`, `pg_dump`):** A user-space PostgreSQL cluster started inside `WORK_PID` (`pg_ctl start`), running schema DDL, transactional `pgbench` read/write batches, multi-table SQL joins/aggregations, `VACUUM ANALYZE`, and `pg_dump` logical backups.
2. **Git & developer CLI (`git`, `grep`, `find`, `tar`, `gzip`, `sha256sum`):** Creating commits, branches, merges, `git log -p`, `git diff`, recursive code searches, and compressed source archives.
3. **C compilation (`gcc`, `clang`, `make`):** Compiling multi-file C sources at `-O0` and `-O2`, linking executables, and running benign numerical test binaries.
4. **Python scientific & unit-test workflow (`python3`, `pytest`):** Running `pytest` unit tests, `numpy`/`scipy` matrix & statistical computations, CSV/JSON transformations, and `matplotlib` PNG chart generation.

## 3. Exact Commands

```bash
# 1. Host-calibrate on 120 active 5-second windows (~10 min) of normal work only
sudo python3 -m deadringer calibrate -m models_frozen/rf-object.joblib \
     --pid "$WORK_PID" --windows 120 --interval 5 --fpr 0.01 \
     -o models_cal/rf-object-host.joblib

# 2. Continuous 2-hour (7,200 s) pure normal-work soak test
sudo python3 -m deadringer watch -m models_cal/rf-object-host.joblib \
     --pid "$WORK_PID" --interval 5 --min-events 50 \
     --log logs/soak_watch_normal.jsonl

# 3. Separate post-soak positive-control check (~3 min, 4 paths x 2 seeds attack + 1 seed benign)
sudo python3 -m deadringer watch -m models_cal/rf-object-host.joblib \
     --pid "$WORK_PID" --interval 5 --min-events 50 \
     --log logs/soak_watch_posctrl.jsonl
```

## 4. Reporting Rule

No recording will be repeated or filtered because of high false-alarm counts or missed positive-control alarms. Only a technical crash or kernel `LostEvents` abort permits restarting, which must be logged in `results/kvm/soak/LOG.md`.
