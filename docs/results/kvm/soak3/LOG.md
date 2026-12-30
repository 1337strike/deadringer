# Soak3 Execution Log (`results/kvm/soak3/LOG.md`)

- **2026-12-30 00:02 (+07:00) — Host preparation (`v0.18.0`):**
  - Pulled `deadringer v0.18.0` (`f9deca9`); left `results/kvm/soak/` and `results/kvm/soak2/` untouched.
  - Copied `docs/results/kvm/soak3/PROTOCOL.md` and `docs/results/kvm/soak3/PROTOCOL.sha256` verbatim to `results/kvm/soak3/` and verified SHA-256 (`1863e497558a5964b9944405c50972ab64be3beec1b713aa23b3af4fbffd304e`).
  - Trained fresh `models/soak3/{lr-object,rf-object,lr-nocount}.joblib` (`v0.18.0`) on host (`.venv/bin/python`, `scikit-learn==1.10.0`) and recorded hashes in `results/kvm/soak3/models_soak3.sha256`.
- **2026-12-30 00:04 (+07:00) — Guest `~/deadringer-soak3` build & `pytest` check passed:**
  - Built `build/workload` and `build/sensor` from clean `v0.18.0` source in `~/deadringer-soak3`.
  - `sudo .venv/bin/python -m deadringer check` passed all required and eBPF items (`[ok]`).
  - `sudo .venv/bin/python -m pytest -q tests -k "old_limit or programs"` passed (`2 passed, 69 deselected in 8.23s`, `0 skipped`).
- **2026-12-30 00:05–02:42 (+07:00) — `experiments/soak.py --per-process` completed in guest `tmux`:**
  - Command exited cleanly (`0`); zero `LostEvents` or `Traceback` in any watcher log; `injections.jsonl` has `80` lines; `sensor_went_blind: false` on all three models (`events` first-20 vs last-20 medians: `59,573.0 -> 121,287.5` for `own-lr-object`, `59,791.5 -> 125,029.0` for `own-rf-object`, `61,046.0 -> 127,534.5` for `lr-nocount`).
  - Zero deviations from `PROTOCOL.md` occurred at any stage.
  - Results (`summary.json`): `own-lr-object` `2.00/h [0.54, 5.12]`, `AUC 0.936 [0.882, 0.978]`, `33/40` attacks, `12/40` benign (H1 held, H2 held, H3 did not hold because benign `12/40 > 8/40`); `own-rf-object` `0.00/h [0.00, 1.84]`, `AUC 0.909 [0.838, 0.962]`, `36/40` attacks, `9/40` benign; `lr-nocount` `80.99/h [69.00, 94.47]`, `AUC 0.708 [0.582, 0.816]`, `27/40` attacks, `13/40` benign.
  - Copied all artefacts to host, powered off guest VM cleanly, wrote `REPORT.md`, packed `~/deadringer-kvm-soak3-results.zip`, and uploaded to Google Drive folder `from antigravity`.
