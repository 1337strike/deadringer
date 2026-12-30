# Per-Process Live Soak Test Report (`soak3`, `deadringer v0.18.0`)

- **Date:** 2026-12-30
- **Tool Version:** `deadringer v0.18.0` (commit `f9deca9`, built from clean source in `~/deadringer-soak3`; `pytest -q tests -k "old_limit or programs"` passed `2 passed, 0 skipped` in `8.23 s`)
- **Environment:** QEMU/KVM guest (`Ubuntu 26.04.1 LTS`, kernel `7.0.0-48-generic`, 4 vCPUs, `6144 MiB` RAM); host and guest `.venv` both running `scikit-learn==1.10.0`, `scipy==1.18.1`, `numpy==2.5.5`, `joblib==1.6.0`
- **Pre-Registered Protocol:** `PROTOCOL.md` (copied verbatim from `docs/results/kvm/soak3/PROTOCOL.md`, SHA-256 `1863e497558a5964b9944405c50972ab64be3beec1b713aa23b3af4fbffd304e` verified via `PROTOCOL.sha256`)
- **Primary Result File:** `results/soak3/summary.json`

---

## 1. Pre-Report Validity Checks

1. **Event volume in first 20 vs. last 20 normal-work windows (`results/soak3/normal_*.jsonl`, `verification_checks.json`):**

   | Log File | Total Windows | `sensor_went_blind` (`summary.json`) | Median `events` (First 20 Windows) | Median `events` (Last 20 Windows) | Overall `events_median` (`summary.json`) | Median `procs` (First 20 → Last 20) |
   |---|---|---|---|---|---|---|
   | `results/soak3/normal_own-lr-object.jsonl` | `1,377` | `false` | `59,573.0` | `121,287.5` | `83,762` | `38.0 → 35.5` |
   | `results/soak3/normal_own-rf-object.jsonl` | `1,365` | `false` | `59,791.5` | `125,029.0` | `84,595` | `36.5 → 35.5` |
   | `results/soak3/normal_lr-nocount.jsonl` | `1,350` | `false` | `61,046.0` | `127,534.5` | `85,697` | `40.5 → 38.5` |

   - `sensor_went_blind` is `false` for all three models, and the last-20 median `events` (`~121k–128k`) is never below half of the first-20 median (`~60k–61k`); both are of the same `~10^5` events/window order of magnitude.
2. **Injected scripts count:** `results/soak3/injections.jsonl` holds **`80` lines** (`10` benign and `10` attack scripts on each of `syscall`, `uring`, `uringq`, and `sqpoll`, seeds from `1900001`).
3. **Watcher logs check:** Zero occurrences of `LostEvents` or `Traceback` across `soak3.log` and all nine `results/soak3/{calibrate,normal,inject}_*.log` files.
4. **Protocol deviation check (`LOG.md`):** Zero deviations, zero crashes, and zero repetitions. **The run is valid.**

---

## 2. Normal-Work False Alarms Over `2.0002` Hours (`results/soak3/summary.json`)

Duration recorded in `summary.json`: `hours = 2.0002081637250053`.

| Model | Mode | Windows (`windows`) | False Alarms (`alarms`) | Alarms / Hour (`alarms_per_hour`) | 95% Poisson Interval (`ci95`) | False Alarms by Program (`false_alarms_by_program`) |
|---|---|---|---|---|---|---|
| **`own-lr-object`** *(main)* | `--per-process` (`LR`, `object`) | **`1,377`** | **`4`** | **`2.00 / h`** (`1.9998`) | **`[0.54, 5.12]`** | **`{"pg_dump": 4, "postgres": 3}`** |
| `own-rf-object` | `--per-process` (`RF`, `object`) | `1,365` | `0` | `0.00 / h` (`0.0`) | `[0.00, 1.84]` | `{}` |
| `lr-nocount` | Whole process tree (`LR`, `object_nocount`) | `1,350` | `162` | `80.99 / h` (`80.9916`) | `[69.00, 94.47]` | `{}` *(whole-window)* |

*(Note on `own-lr-object`'s `4` false-alarm windows: `pg_dump` crossed its calibrated program threshold in all `4` windows, and `postgres` also crossed its threshold in `3` of those `4` windows, as the database dump grew larger later in the 2-hour run.)*

---

## 3. Script Detection Beside Busy Normal Work (`results/soak3/summary.json`)

All values below are copied directly from `results/soak3/summary.json` (`alarmed_with_script`, `alarms_on_sink`, `script_auc`, `script_auc_ci95`):

| Model | Class | `syscall` | `uring` | `uringq` | `sqpoll` | Total Flagged (`/ 40`) | Alarms on Sink (`alarms_on_sink`) | Script AUC `[95% CI]` (`script_auc`, `script_auc_ci95`) |
|---|---|---|---|---|---|---|---|---|
| **`own-lr-object`** *(main)* | **Benign** | `3/10` | `3/10` | `3/10` | `3/10` | **`12/40`** (`30.0%`) | **`37`** | **`0.936 [0.882, 0.978]`** (`0.93625`) |
| **`own-lr-object`** *(main)* | **Attack** | `9/10` | `7/10` | `9/10` | `8/10` | **`33/40`** (`82.5%`) | ↑ | ↑ |
| `own-rf-object` | Benign | `2/10` | `3/10` | `2/10` | `2/10` | `9/40` (`22.5%`) | `37` | `0.909 [0.838, 0.962]` (`0.909375`) |
| `own-rf-object` | Attack | `9/10` | `8/10` | `10/10` | `9/10` | `36/40` (`90.0%`) | ↑ | ↑ |
| `lr-nocount` | Benign | `2/10` | `4/10` | `3/10` | `4/10` | `13/40` (`32.5%`) | `0` *(whole-window)* | `0.708 [0.582, 0.816]` (`0.7075`) |
| `lr-nocount` | Attack | `6/10` | `7/10` | `7/10` | `7/10` | `27/40` (`67.5%`) | ↑ | ↑ |

- **Secondary comparison (`PROTOCOL.md`, `verification_checks.json`):** Paired bootstrap over the `80` scripts gives `AUC(own-lr-object) - AUC(lr-nocount)` = **`+0.229 [+0.120, +0.342]`** (`0.936` vs. `0.708`).

---

## 4. Verdicts on Pre-Registered Hypotheses (all for `own-lr-object`)

- **H1 (`<= 14.4` false-alarm windows per hour in 2 hours of normal work):** **Held.**
  `own-lr-object` raised **`4` false alarms in `2.0002` hours = `2.00 / h`** (`95%` CI `[0.54, 5.12]`), well below `14.4 / h` (and `40x` lower than whole-window `lr-nocount` at `80.99 / h`).
- **H2 (attack scripts score above benign ones: `script_auc >= 0.80` and 95% CI above `0.5`):** **Held.**
  `own-lr-object` achieved **`AUC = 0.936` with 95% CI `[0.882, 0.978]`**, exceeding both the `0.80` point requirement and the `> 0.5` interval bound.
- **H3 (at its thresholds, flags at least `24 / 40` attack scripts AND at most `8 / 40` benign scripts):** **Did not hold.**
  `own-lr-object` met the attack detection requirement with **`33 / 40` attack scripts flagged** (`>= 24`, uniform across `syscall` `9/10`, `uring` `7/10`, `uringq` `9/10`, `sqpoll` `8/10`), **but flagged `12 / 40` benign scripts** (`3/10` on each path at the default `0.5` threshold for programs unseen during calibration), exceeding the `<= 8 / 40` benign limit by `4` scripts. *(Comparison model `own-rf-object` had `0` false alarms in 2 hours, `AUC = 0.909 [0.838, 0.962]`, `36 / 40` attack scripts flagged, and `9 / 40` benign scripts flagged.)*
