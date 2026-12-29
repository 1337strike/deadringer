# Two hours of normal work under `watch` (v0.17.0)

`experiments/soak.py` in the KVM guest, run by Gemini (Google) as `PROTOCOL.md` says; the repeat of the
void run in `../soak_v0160_void/`. `REPORT.md` is the report written with the run, `summary.json` the
numbers. Both pre-registered hypotheses failed: LR without counts raised 77 false
alarms per hour (target at most 14.4), and it raised alarms on more attack than benign scripts on
three of the four paths only (on `sqpoll` 3 against 5 of 10). LR with counts did so on all four, by
one to five scripts of ten. Over all paths none of the three models ranks attack scripts significantly
above benign ones (AUC 0.56 to 0.58, exploratory, not in the protocol). The workload grows during the run (the PostgreSQL table and the git repository), and most of
the LR alarms fall in windows busier than any used for calibration.
