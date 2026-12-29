# Two hours of normal work under `watch` (v0.17.0)

`experiments/soak.py` in the KVM guest, run by Gemini (Google) as `PROTOCOL.md` says; the repeat of the
void run in `../soak_v0160_void/`. `REPORT.md` is the report written with the run, `summary.json` the
numbers. Both pre-registered hypotheses failed: LR without counts raised 77 false alarms per hour
(target at most 14.4), and no model raised alarms on more attack than benign scripts on all four
paths. The workload grows during the run (the PostgreSQL table and the git repository), and most of
the LR alarms fall in windows busier than any used for calibration.
