# Two hours on a busy host, each process judged on its own: protocol

Written on 29 December 2026, before the run. deadringer 0.18.0, the KVM guest of `soak2`, the same work
(`experiments/soak_workload.sh`), new script seeds from 1900001.

## What was known when this was written

- `soak2` (0.17.0), whole windows: `lr-nocount` raised 77 false alarms per hour and did not rank attack scripts
  significantly above benign ones.
- On recorded two-second windows, `lr-object` on the script's own process has an AUC of 0.94 to 0.95 on three sets
  (`docs/results/per_process`). At a threshold of 0.5 it flags 81% to 84% of the attacks and 8% to 14% of the benign
  scripts there.
- Short rehearsals in a slow emulated VM, with other seeds than this run, shaped the design. They showed that the local
  server a script forks has to be left out (it stands in for a remote host), that programs need thresholds of their own,
  and that a threshold just above the highest normal score is too tight. Hence the margin of 1 in log-odds. With the
  rules below, the last rehearsal of useful size (3 scripts per class and path, 5 minutes of normal work) flagged 9 of 12
  attack and 0 of 12 benign scripts, and raised 2 false alarms; one came from a mistake in the book-keeping of finished
  processes, which is fixed.

## Models

Trained on the host on the `syscall` path of `laptop_train`, `laptop_real` and `laptop_real_mixed`, then frozen.

| Name in the results | Detector and view | Judges |
|---|---|---|
| **`own-lr-object`** (main) | LR, object view | each process |
| `own-rf-object` | RF, object view | each process |
| `lr-nocount` | LR, object view without counts | whole windows, as in `soak2` |

Thresholds. `own-*`: 0.5 for a program that calibration did not see; for the others the highest score of their normal work
plus 1 in log-odds, if that is above 0.5. `lr-nocount`: 1% false alarms on the 240 calibration windows, as in `soak2`.

## Hypotheses, all for `own-lr-object`

- **H1.** At most 14.4 windows per hour raise a false alarm in two hours of normal work, the bar that `lr-nocount` missed
  in `soak2`.
- **H2.** Attack scripts score above benign ones: the AUC is at least 0.80 and its 95% interval lies above 0.5. A script's
  score is the highest that its own process reached.
- **H3.** At its thresholds it flags at least 24 of the 40 attack scripts and at most 8 of the 40 benign ones.

Secondary, no pass or fail: the AUC of `own-lr-object` minus that of `lr-nocount` on the same scripts, with a bootstrap
over scripts; `own-rf-object`; false alarms by program; alarms on the scripts' local server.

## Rules

- One run. It is not repeated because of its result. After a crash or lost events it is repeated once, and `LOG.md` says so.
- The run is void if `summary.json` says `sensor_went_blind: true` for any model, or if the median number of events in the
  last 20 windows of normal work is below half of that in the first 20.
- Every hypothesis is reported, held or not.
