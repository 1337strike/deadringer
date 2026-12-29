# Multi-Hour Live `watch --log` Normal-Work Soak Report (`v0.16.0`)

- **Date:** 2026-12-29
- **Pre-Registered Protocol:** `results/kvm/soak/PROTOCOL.md` (SHA-256 `e8d574055974e92c0f9a2b005bc940fd9989a76a9381a13904f70516d6c78f8e`, locked in `results/kvm/soak/PROTOCOL.sha256` before recording)
- **Raw Window Logs:** `results/kvm/soak/logs/soak_watch_normal.jsonl` (2.0-hour normal soak), `results/kvm/soak/logs/soak_activity.jsonl` (5,702 timestamped workload cycles), `results/kvm/soak/logs/soak_watch_posctrl.jsonl` & `results/kvm/soak/logs/posctrl_injections.jsonl` (post-soak positive control)
- **Structured Metrics File:** `results/kvm/soak/summary.json`

---

## 1. Setup and Workload Summary

- **Environment:** QEMU/KVM guest (`Ubuntu 26.04.1 LTS`, kernel `7.0.0-48-generic`, 4 vCPUs, `6144 MiB` RAM, `bpf` active in `/sys/kernel/security/lsm`, `io_uring_disabled = 0`) running unmodified `deadringer v0.16.0` inside `.venv` (`scikit-learn==1.10.0`, `scipy==1.18.1`, `numpy==2.5.5`, `joblib==1.6.0`).
- **Base Frozen Model:** `models/syscall/rf-object.joblib` (Random Forest, `object` view, trained only on laptop `syscall`-path synthetic episodes + `laptop_real` + `laptop_real_mixed`; never trained on `io_uring`, `git`, `gcc`, `clang`, `pytest`, `tar`/`gzip`, or Ubuntu 26.04 PostgreSQL).
- **Watched Process Tree (`WORK_PID=4642`):** A single parent shell running a local **PostgreSQL 18.7** cluster (`initdb`, `pg_ctl start`, `pgbench`, `psql` DDL/DML/joins/`ANALYZE`, periodic `pg_dump | gzip`) together with continuous developer cycles (`git` status/diff/commit/log, `grep`, `find`, `gcc -O2` and `clang -O0 -g` multi-file C builds, `pytest`, `numpy`/`scipy` statistics, `matplotlib` PNG rendering, and `tar`/`gzip`/`sha256sum` archiving), totaling **`5,702` completed activity cycles** and **`2,628,371` recorded kernel events** across the 2-hour normal soak (`results/kvm/soak/summary.json` → `normal_soak`).
- **Host Calibration (`results/kvm/soak/logs/01_calibrate.log`):**
  `deadringer calibrate --windows 120 --interval 5 --fpr 0.01` observed `120` five-second normal-work windows (max score `0.700`) and set the calibrated alarm threshold of `models_cal/rf-object-host.joblib` to **`score >= 0.680`**.

---

## 2. False Alarms per Hour Over 2.0 Hours of Normal Work (`results/kvm/soak/summary.json` → `normal_soak`)

Over **`7,200.0` wall-clock seconds (`2.000` hours)**, `deadringer watch --interval 5 --min-events 50 --log logs/soak_watch_normal.jsonl` recorded **`1,420` active 5-second windows** (`1.972` active window hours; median `649` events/window, 95th percentile `805`, max `90,870`). Window scores ranged from `0.505` to `0.690` (25th percentile `0.520`, median `0.540`, mean `0.537`, 95th percentile `0.555`, 99th percentile `0.635`).

| Threshold Rule | Threshold | False Alarms (`/ 1,420` Windows) | Share of Windows | Alarms / Hour (Wall `2.000 h`, `[95% Poisson CI]`) | Alarms / Hour (Active `1.972 h`, `[95% Poisson CI]`) | Pre-Registered Expectation |
|---|---|---|---|---|---|---|
| **Host-calibrated (`calibrate --fpr 0.01`)** | **`0.680`** | **`2 / 1,420`** | **`0.14%`** | **`1.00 / h [0.12, 3.61]`** | **`1.01 / h [0.12, 3.66]`** | **H1 (`< 5.0 / h`): met** |
| Earlier KVM `watch_eval_syscall` (`--fpr 0.05`) | `0.660` | `7 / 1,420` | `0.49%` | `3.50 / h [1.41, 7.21]` | `3.55 / h [1.43, 7.31]` | Reference |
| Laptop `watch_eval_syscall` (`--fpr 0.05`) | `0.650` | `10 / 1,420` | `0.70%` | `5.00 / h [2.40, 9.20]` | `5.07 / h [2.43, 9.32]` | Reference |
| **Uncalibrated detector default** | **`0.500`** | **`1,420 / 1,420`** | **`100.00%`** | **`710.00 / h [673.55, 747.91]`** | **`720.00 / h [683.03, 758.45]`** | **H2 (uncalibrated baseline)** |

### Key Observations on Normal Work
1. **Uncalibrated deployment fails completely (`710` alarms/hour):** Without calibration (`threshold = 0.500`), every single 5-second window (`1,420 / 1,420`) false-alarmed because unseen developer and database programs shifted baseline RF scores into `[0.505, 0.555]`. Host calibration is mandatory before running `watch` on a real machine.
2. **Host calibration brings false alarms down to `1.00 / hour`:** At the calibrated threshold (`0.680`), only `2` windows in 2 hours alarmed (`window_index` `23` with `84,726` events, score `0.690`; and `window_index` `26` with `75,544` events, score `0.690`), both occurring during heavy multi-tool bursts (`75k–85k` events/5s).

### Breakdown by Overlapping Workload Activity (`normal_soak.by_overlapping_activity`)

| Activity Type | Cycles Completed | Overlapping 5s Windows | Median Events | Median Score | 95th-Pct Score | Max Score | Calibrated Alarms (`>= 0.680`) | Uncalibrated Alarms (`>= 0.500`) |
|---|---|---|---|---|---|---|---|---|
| `git_cli` | `1,141` | `1,035` | `682.0` | `0.545` | `0.555` | `0.690` | `2` | `1,035` |
| `c_compile_gcc_clang` | `1,141` | `1,076` | `666.0` | `0.545` | `0.555` | `0.690` | `1` | `1,076` |
| `postgresql_sql_pgbench` | `1,140` | `1,074` | `645.0` | `0.540` | `0.560` | `0.690` | `1` | `1,074` |
| `python_pytest_scipy_matplotlib` | `1,140` | `1,351` | `645.0` | `0.540` | `0.555` | `0.690` | `2` | `1,351` |
| `tar_gzip_sha256` | `1,140` | `1,065` | `666.0` | `0.545` | `0.555` | `0.690` | `2` | `1,065` |

---

## 3. Post-Soak Positive-Control Sanity Check (`results/kvm/soak/summary.json` → `positive_control`)

Immediately after closing `soak_watch_normal.jsonl`, a separate `deadringer watch` run (`logs/soak_watch_posctrl.jsonl`, using the same calibrated model `rf-object-host.joblib` at `threshold = 0.680`) executed `deadringer simulate` across all four paths (`1` benign seed `1600000` + `2` attack seeds `1600001`, `1600002` per path) while background developer/database work continued:

| Path | Benign `seed 1600000` Score (`Alarm`) | Attack `seed 1600001` Score (`Alarm`) | Attack `seed 1600002` Score (`Alarm`) |
|---|---|---|---|
| `syscall` | `0.635` (`0`) | **`0.685` (`1` — ALARM)** | `0.655` (`0`) |
| `uring` | `0.610` (`0`) | `0.650` (`0`) | `0.655` (`0`) |
| `uringq` | `0.610` (`0`) | `0.640` (`0`) | `0.655` (`0`) |
| `sqpoll` | `0.610` (`0`) | `0.645` (`0`) | `0.660` (`0`) |

### Honest Sensitivity Trade-Off
- **Ranking separation holds across all paths:** Every simulated attack window (`0.640–0.685`) scored higher than every benign `simulate` window (`0.610–0.635`) and well above the 95th percentile of normal developer/PostgreSQL windows (`0.555`), with near-identical scores across `syscall`, `uring`, `uringq`, and `sqpoll`.
- **Strict `--fpr 0.01` calibration (`0.680`) trades recall for low false alarms:** At `threshold = 0.680`, **`0 / 4` benign injections alarmed, and only `1 / 8` attack injections crossed `0.680`** (`syscall` seed `1600001` at `0.685`). At `threshold = 0.650` (`5.0` false alarms/hour on the 2-hour normal soak), `5 / 8` attack injections cross (`0 / 4` benign injections); at `0.640`, `8 / 8` attack injections cross (`0 / 4` benign injections). Because the full `object` view includes total operation counts, rare `75k–90k`-event compilation/archiving bursts push the `--fpr 0.01` threshold up to `0.680`, compressing recall on single-burst 5-second attack windows.

---

## 4. Incidents, Deviations, and Limitations

- **Incidents / lost events / deviations:** `0` crashes, `0` kernel `LostEvents`, `0` repetitions, and `0` deviations from `results/kvm/soak/PROTOCOL.md`.
- **Limitations:**
  1. **Automated mixed workload in a KVM guest, not multi-day human typing:** Although all applications (`PostgreSQL 18.7`, `git`, `gcc`, `clang`, `pytest`, `scipy`, `matplotlib`, `tar`/`gzip`) are real unmodified binaries unseen during training, the 2-hour session was driven by a cyclic shell loop inside the KVM guest rather than days of interactive human desktop/server use.
  2. **Positive control used synthetic `deadringer simulate`:** The post-soak positive control tested simulated attack I/O patterns from `src/workload.c`, not real malware.
