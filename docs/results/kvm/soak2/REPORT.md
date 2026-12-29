# Soak Test Report with Fixed eBPF Process-Tracking Sensor (`soak2`, `deadringer v0.17.0`)

- **Date:** 2026-12-29
- **Tool Version:** `deadringer v0.17.0` (commit `f2dab96`, built from clean source in `~/deadringer-soak2`; `pytest -q tests -k old_limit` passed `1 passed` in `8.80 s`)
- **Environment:** QEMU/KVM guest (`Ubuntu 26.04.1 LTS`, kernel `7.0.0-48-generic`, 4 vCPUs, `6144 MiB` RAM), guest `.venv` and host `.venv` both running `scikit-learn==1.10.0`, `scipy==1.18.1`, `numpy==2.5.5`, `joblib==1.6.0`
- **Pre-Registered Protocol:** `PROTOCOL.md` (SHA-256 `f34082852bd8c18a3aec5062d31ba47489323eb8a21c9e78063a38276cdf5366` in `PROTOCOL.sha256`, unchanged)
- **Primary Result File:** `results/soak2/summary.json`

---

## 1. Validity and Integrity Checks

### A. Sensor Process and Event Continuity (`normal_*.jsonl`, `window_medians_check.json`)

Unlike `v0.16.0`, the `v0.17.0` sensor evicted finished child processes from its BPF map and continued tracking new child processes throughout the entire `2.0002`-hour normal-work phase (`sensor_went_blind: false` for all three models in `results/soak2/summary.json`). Across the 2 hours, `procs` per 5-second window stayed near `~38–41`, while `events` per window stayed in the `~55k–127k` range (growing modestly over the 2 hours as `soak_workload.sh` accumulated rows in PostgreSQL `ev` and commits/files in the git repository):

| Log File | Total Windows | `sensor_went_blind` (`summary.json`) | Median `procs` (First 20 Windows) | Median `procs` (Last 20 Windows) | Median `events` (First 20 Windows) | Median `events` (Last 20 Windows) | Overall `events_median` (`summary.json`) |
|---|---|---|---|---|---|---|---|
| `results/soak2/normal_lr-nocount.jsonl` | `1,347` | `false` | `41.0` | `38.0` | `55,341.5` | `125,303.5` | `85,781` |
| `results/soak2/normal_lr-object.jsonl` | `1,346` | `false` | `41.0` | `37.5` | `55,343.0` | `127,151.5` | `86,342` |
| `results/soak2/normal_rf-object.jsonl` | `1,335` | `false` | `38.5` | `39.0` | `56,075.5` | `126,561.0` | `86,808` |

- **Validity rule check:** `sensor_went_blind` is `false` for every model, and first-20 vs. last-20 `procs` (`38.5–41.0` vs. `37.5–39.0`) and `events` (`~5.5e4` vs. `~1.26e5`) remain of the same order of magnitude. **The run is valid.**
- **Injected scripts count:** `results/soak2/injections.jsonl` contains **`80` lines** (`10` benign and `10` attack scripts on each of `syscall`, `uring`, `uringq`, and `sqpoll`, seeds `1700001–1700010`).

---

## 2. Normal-Work False Alarms Over `2.0002` Hours (`results/soak2/summary.json`)

Each model was calibrated live on `240` five-second normal-work windows (`20` minutes) at `--fpr 0.01` (`lr-nocount` threshold `0.738`, `lr-object` threshold `0.904`, `rf-object` threshold `0.700`), then watched the same `soak_workload.sh` process tree (`git`, `gcc`, `clang`, PostgreSQL 18.7, `pytest`/`numpy`/`scipy`, `tar`/`gzip`) side by side for `2.000207` hours:

| Model | Role | Windows (`windows`) | False Alarms (`alarms`) | Alarms / Hour (`alarms_per_hour`) | 95% Poisson Interval (`ci95`) |
|---|---|---|---|---|---|
| **`lr-nocount`** | **Main model** (`LR`, `object_nocount`) | **`1,347`** | **`155`** | **`77.49 / h`** | **`[65.77, 90.70]`** |
| `lr-object` | Comparison (`LR`, `object` with counts) | `1,346` | `193` | `96.49 / h` | `[83.36, 111.11]` |
| `rf-object` | Comparison (`RF`, `object` with counts) | `1,335` | `9` | `4.50 / h` | `[2.06, 8.54]` |

---

## 3. Scripts Raising an Alarm Beside Normal Work (`results/soak2/summary.json` → `alarmed_with_script`)

Counts below are taken directly from `summary.json` (`alarmed_with_script`), counting a script only when at least one overlapping 5-second window crossed that model's calibrated threshold (`alarm == 1`):

| Model | Class | `syscall` | `uring` | `uringq` | `sqpoll` | Total Across 4 Paths |
|---|---|---|---|---|---|---|
| **`lr-nocount`** | **Benign scripts** | `2/10` | `2/10` | `2/10` | `5/10` | `11/40` (`27.5%`) |
| **`lr-nocount`** | **Attack scripts** | `5/10` | `3/10` | `4/10` | `3/10` | `15/40` (`37.5%`) |
| `lr-object` | Benign scripts | `2/10` | `1/10` | `2/10` | `3/10` | `8/40` (`20.0%`) |
| `lr-object` | Attack scripts | `3/10` | `3/10` | `7/10` | `4/10` | `17/40` (`42.5%`) |
| `rf-object` | Benign scripts | `3/10` | `2/10` | `2/10` | `3/10` | `10/40` (`25.0%`) |
| `rf-object` | Attack scripts | `1/10` | `6/10` | `2/10` | `4/10` | `13/40` (`32.5%`) |

---

## 4. Verdicts on Pre-Registered Hypotheses (H1 and H2)

- **H1 (`lr-nocount` false-alarm rate `<= 14.4 / h`):** **Did not hold (`not met`).**
  `lr-nocount` produced **`77.49` false alarms per hour** (`155` alarms in `2.0002` hours, 95% CI `[65.77, 90.70]`), exceeding the `14.4 / h` bound by more than `5x`. Although dropping operation counts reduced LR false alarms relative to `lr-object` (`96.49 / h`), both linear models drifted badly over the 2-hour session as the growing PostgreSQL table and git repository increased per-window activity volume from `~55k` events during early windows to `~125k` events in late windows. Only `rf-object` stayed low at **`4.50` false alarms per hour** (`[2.06, 8.54]`).
- **H2 (for `lr-nocount`, more attack scripts than benign scripts raise an alarm on *each* of the four paths):** **Did not hold (`not met`).**
  `lr-nocount` raised more alarms on attack scripts than benign scripts on three of the four paths (`syscall`: `5/10` vs. `2/10`; `uring`: `3/10` vs. `2/10`; `uringq`: `4/10` vs. `2/10`), **but not on `sqpoll` (`3/10` attack vs. `5/10` benign)**. Under the background noise of continuous compilation, git, archiving, and PostgreSQL activity (`~86k–125k` events per 5-second window, ~`50–100x` larger than a single injected script), thresholded single-window recall across all three detectors was weak (`13/40` to `17/40` attacks vs. `8/40` to `11/40` benign scripts).

---

## 5. Technical Incidents and Protocol Compliance

- **Crashes, lost kernel events, or repetitions:** `0` crashes, `0` lost-event errors, `0` repetitions, and `0` edits to `experiments/soak.py` or `experiments/soak_workload.sh`.
- **Deviations from `PROTOCOL.md`:** None (`PROTOCOL.sha256` verified identical).
