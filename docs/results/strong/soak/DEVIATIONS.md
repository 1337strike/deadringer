# Deviations from PROTOCOL.md

Written before the run itself. PROTOCOL.md is unchanged (SHA-256 39247d16…).

## 1. The rehearsal could not see the scripts (1 Jan 2027)

The rehearsal ran to its end, but both watchers flagged 0 of 24 scripts and every AUC came out at exactly 0.500, the
canary probes included, which the secret-file rule should flag every time.

Cause: with `--levels` or `--probes`, `build/workload` makes its sandbox and then executes itself again through
`/proc/self/exe`, so that it is judged from the start of the script. The kernel names a process after the file it
executes, so that second process was called `exe` instead of `workload`. `soak.py` counts only the processes named
`workload` as the script's own, so it found none and counted every script as missed.

Fix: the workload executes its own path (from `readlink("/proc/self/exe")`), so the process keeps the name
`workload`. What the script does after that exec is unchanged. `soak.py` now also reports how many scripts it saw
(`scripts_seen`) and warns if that is fewer than all of them.

Not affected: the recordings of E11 (`experiments/strong.py`, `experiments/ordinary.py`), which take a script's
events by its process, not by its name, and all earlier soak runs, which ran without `--levels` and `--probes`.

Nothing else changes: not the models (same SHA-256), the thresholds, the commands, the seeds or the predictions. The
numbers of the rehearsal are not reported. The rehearsal is run once more with the fix before the run.
