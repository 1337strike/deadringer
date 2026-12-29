# Soak2 Execution Log (`results/kvm/soak2/LOG.md`)

- **2026-12-29 17:12 (+07:00) — Pre-registration & host training:**
  - Pulled `deadringer v0.17.0` (`f2dab96`); left prior `results/kvm/soak/` untouched.
  - Wrote `results/kvm/soak2/PROTOCOL.md` and locked `results/kvm/soak2/PROTOCOL.sha256`.
  - Trained `models/soak/{lr-nocount,lr-object,rf-object}.joblib` on host (`.venv/bin/python`, `scikit-learn==1.10.0`) and recorded checksums in `results/kvm/soak2/models_soak.sha256`.
- **2026-12-29 17:13 (+07:00) — Guest `~/deadringer-soak2` setup & `old_limit` test passed:**
  - Built `build/workload` and `build/sensor` from `v0.17.0` source in `~/deadringer-soak2`.
  - `sudo .venv/bin/python -m deadringer check` passed all required & eBPF checks (`[ok]`).
  - `sudo .venv/bin/python -m pytest -q tests -k old_limit` passed (`1 passed, 66 deselected in 8.80s`).
- **2026-12-29 17:13–19:51 (+07:00) — `experiments/soak.py` completed in guest `tmux`:**
  - Ran `sudo .venv/bin/python experiments/soak.py -m models/soak/*.joblib -o results/soak2 --user ubuntu --hours 2 2>&1 | tee soak2.log` (`exit 0`).
  - Verified `sensor_went_blind: false` on all 3 models (`procs` first-20 vs last-20 medians: `41.0 -> 38.0`, `41.0 -> 37.5`, `38.5 -> 39.0`; `events` first-20 vs last-20 medians: `55,341.5 -> 125,303.5`, `55,343.0 -> 127,151.5`, `56,075.5 -> 126,561.0`), and `injections.jsonl` = `80` lines.
  - Results (`summary.json`): `lr-nocount` `77.49/h [65.77, 90.70]` (H1 did not hold; H2 did not hold due to `sqpoll` `3/10` attack vs `5/10` benign); `lr-object` `96.49/h [83.36, 111.11]`; `rf-object` `4.50/h [2.06, 8.54]`.
  - Copied results to host, powered off guest VM cleanly, wrote `REPORT.md`, packed `~/deadringer-kvm-soak2-results.zip`, and uploaded to Google Drive.
