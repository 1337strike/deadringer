# Pre-Registration Protocol: Live Normal-Work Soak Test (`soak2`, `deadringer v0.17.0`)

- **Date:** 2026-12-29 (`2026-12-29T17:12:00+07:00`)
- **Tool Version:** `deadringer v0.17.0` (commit `f2dab96`, fixing eBPF tracked-process map eviction so finished child processes leave the map in long runs)
- **Venue:** Isolated QEMU/KVM guest (`~/vm/deadringer-kvm`, Ubuntu 26.04.1 LTS, kernel `7.0.0-48-generic`, 4 vCPUs, `6144 MiB` RAM); guest `.venv` uses `scikit-learn==1.10.0` matching host `.venv`. Prior folder `results/kvm/soak/` (recorded under `v0.16.0`) is left untouched and unused.

## 1. Models Evaluated Side by Side

Trained on the host (`.venv/bin/python`, `scikit-learn==1.10.0`) on `--paths syscall` of `data/laptop_train.jsonl.gz data/laptop_real.jsonl.gz data/laptop_real_mixed.jsonl.gz`:
1. **`lr-nocount`** (`models/soak/lr-nocount.joblib`: `--detector LR --view object_nocount --paths syscall`) — **Main model**, the detector that the paper recommends for live use.
2. **`lr-object`** (`models/soak/lr-object.joblib`: `--detector LR --view object --paths syscall`) — Comparison model (with operation counts).
3. **`rf-object`** (`models/soak/rf-object.joblib`: `--detector RF --view object --paths syscall`) — Comparison model (with operation counts).

## 2. Pre-Registered Hypotheses and Rules

- **Main model:** `lr-nocount`, the detector that the paper recommends for live use. The other two (`lr-object` and `rf-object`) are for comparison.
- **H1:** With `--fpr 0.01` and 5-second windows, about 7 false alarms per hour are expected by design (720 windows per hour times 1%). **H1 holds if `lr-nocount` stays at or below `14.4` false alarms per hour**, twice that number.
- **H2:** For `lr-nocount`, **more attack scripts than benign scripts raise an alarm, on each of the four paths** (`syscall`, `uring`, `uringq`, and `sqpoll`). An attack or benign script is counted as raising an alarm only if the calibrated threshold was crossed (`alarm == 1`).
- **Validity rule:** If `summary.json` reports `sensor_went_blind: true` for any model, the run is void, whatever the alarm rate.
- **Stopping rule:** One run. Do not repeat it because of the result. Repeat only after a crash or lost events, and log that in `results/kvm/soak2/LOG.md`.

## 3. Exact Execution Command (in Guest `tmux`)

```bash
sudo .venv/bin/python experiments/soak.py -m models/soak/*.joblib \
    -o results/soak2 --user ubuntu --hours 2 2>&1 | tee soak2.log
```
(Default settings of `experiments/soak.py`: `--windows 240` calibration windows, `--interval 5.0`, `--fpr 0.01`, `--scripts 10` benign and `10` attack scripts on each of the 4 paths = `80` injected scripts starting at `--first-seed 1700001`.)
