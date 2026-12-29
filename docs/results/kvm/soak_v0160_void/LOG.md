# Soak Test Execution Log (`results/kvm/soak/LOG.md`)

- **2026-12-29 12:13 (+07:00) — Pre-registration completed:**
  - Created `results/kvm/soak/PROTOCOL.md` (pre-registering hypothesis `< 5.0` false alarms/hour after 120-window `--fpr 0.01` live calibration on `models/syscall/rf-object.joblib`, 2-hour continuous normal developer + PostgreSQL soak test, and separate post-soak positive-control check) and locked its SHA-256 in `results/kvm/soak/PROTOCOL.sha256`.
- **2026-12-29 12:16–14:29 (+07:00) — Calibration, 2-hour soak, and positive control completed in guest `tmux`:**
  - `deadringer calibrate --windows 120 --interval 5 --fpr 0.01` completed (`max=0.700`, calibrated threshold `0.680` saved in `models_cal/rf-object-host.joblib`).
  - `deadringer watch --interval 5 --min-events 50 --log logs/soak_watch_normal.jsonl` ran continuously for `7,200` wall-clock seconds (`1,420` active 5-second windows, `5,702` developer + PostgreSQL activity cycles, `2,628,371` events, `0` lost-event aborts): **`2` false alarms (`1.00 / h` wall-clock, `1.01 / h` active windows)** at calibrated threshold `0.680` vs `1,420 / 1,420` (`710.0 / h`) at uncalibrated default `0.500`.
  - Post-soak positive-control run (`logs/soak_watch_posctrl.jsonl`): `0 / 4` benign injections alarmed (`0.610–0.635`); attack injections scored `0.640–0.685` across `syscall`, `uring`, `uringq`, `sqpoll` (`1 / 8` >= `0.680`; `5 / 8` >= `0.650`).
  - Copied all logs, calibrated model, scripts, and guest logs to `results/kvm/soak/`; verified SHA-256 checksums; powered off guest VM cleanly; generated `results/kvm/soak/summary.json` and `results/kvm/soak/REPORT.md`.
