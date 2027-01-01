# E11, third round: models that learn what the watcher sees

Written on 1 January 2027, before any test recording below existed. Rounds 1 and 2 and the busy-host run
(`../REPORT.md`, `../v2/`, `../soak/`) are not changed.

## Why a third round

The busy-host run found that the live watcher does not see a script as the recordings did (`../soak/REPORT.md`,
`experiments/parity.py`): it judges a process from its exec on, with the start-up of the program; the recordings of
the scripts began after it, called the sandbox folder `work`, and sent the output to a pipe. Ordinary programs were
recorded from their exec. So the profile model could tell scripts from ordinary programs by how they were recorded.

## What changed

- Scripts are recorded the way the watcher sees them (`collect.FromExec`, `adaptive.py record --from-exec`): from the
  exec on, directory classes from the folders that `places.py` marks, output through a pipe. Each script also yields
  its setup process (making the sandbox), which is trained on as benign and judged apart, never as a script.
- `soak.py` sends the script's output through a pipe too.
- Gate, met before this protocol: `parity.py --from-exec` on 56 new scripts (seeds 4810001 on, all four paths). The
  score of the same script recorded and watched differs by a median of 0.0000002; by more than 0.05 for 1 of 56
  (`../parity/parity3.json`).
- The recordings of the laptop (`laptop_*`), made the old way, are no longer used for training.

## Training and the choice of model (done before this protocol)

Training data, all on the emulated machine (kernel 7.0.0-56), seeds never used before: `r3_base` (300 seeds, benign and
attack, every path, level none: seeds 3100001-3100300), `r3_adapt` (slow, mimic, both, mmap: 3200001-3200120),
`r3_trunc` (3250001-3250040), and `ordinary_train` of round 1 (ordinary programs, already recorded from their exec).

Five-fold cross-validation (`check.json`, `check2.json`), chosen by the rule of rounds 1 and 2: the highest mean share
of attacks caught at 5% false alarms over the six levels, among models that flag at most 1% of ordinary processes at a
score of 0.5. Only RF met the 1% (0.66%); LR flagged 1.79%, XGB 1.62% and every mean of them 1.21%. So the model is
**`rf-profile`**: RF on the profile view, trained on all of the above.

Models (SHA-256):

- `models/r3/rf-profile.joblib` b0b817101e7a2c6e44f3125644bd45ca4d36cf677d49380ffb13f57996f17820 (the model of this round)
- `models/strong2/mean-profile.joblib` 738a8e9d4bd7855395fa44af63b28c1b589bc7579094adde820f6aad2adb54af (round 2)
- `models/strong2/rf-object.joblib` 2aaf54a2cda4f96779be585fd105136fc94b5f21fd972d3c5c6e67da20fc7444 (the paper's)

## Test recordings (emulated machine, all hooks, from exec, new seeds)

- calibration: `adaptive.py record --from-exec --stage calibration --levels none -n 60 --first-seed 3600001`; only its
  benign scripts set the threshold (`deadringer calibrate --fpr 0.05`).
- `adaptive.py record --from-exec --levels none slow mimic both mmap -n 100 --first-seed 3400001`, and
  `--levels none truncate -n 40 --first-seed 3450001`.
- ordinary programs: `ordinary.py --group test -n 8 --first-seed 7001` (the 20 test activities of round 2, new seeds).

Judged once with `strong.py judge`, setup processes apart.

## Predictions, for `rf-profile` unless named

1. Level none: AUC at least 0.93; at least 75% caught at the 5% threshold.
2. mmap: at least 75% caught at 5%. truncate: at least 40%.
3. mimic: exfiltrations and beacons caught at 5% in at most 20% each (they run the code of the benign sync and fetch).
4. Ordinary programs at 0.5: at most 2% of processes.
5. At the calibrated threshold: between 2% and 10% of the benign test scripts flagged; at most 1% of setup processes.
6. `mean-profile` of round 2, on these recordings: AUC at level none below that of `rf-profile`.

No prediction for `rf-object`; its numbers are reported beside the others.

## Busy host, after the test (run by the authors on their laptop)

    sudo .venv/bin/python experiments/soak.py --per-process models/r3/rf-profile-cal.joblib models/strong2/rf-object.joblib \
         -o results/soak_r3 --user USER --hours 2 --windows 240 --scripts 10 --levels mimic mmap truncate --probes 5 \
         --first-seed 3000101

`rf-profile-cal` is `rf-profile` with the threshold of the calibration above; its SHA-256 is added to this file before
the run, with nothing else changed.

`models/r3/rf-profile-cal.joblib` f187cda1b4396c5636e8169c1523dcb64b350c2a1660974c33d8ff197710569b (threshold 0.740,
set on the 240 benign scripts of the calibration recordings; added after the calibration, before the busy-host run). Predictions for `own-rf-profile-cal`:

7. At most 5 false alarms per hour; secret probes flagged in at least 18 of 20; plain and connect probes in at most 4
   of 20 each.
8. Plain attacks flagged in at least 26 of 40; benign scripts in at most 6 of 40.
9. mmap attacks flagged in at least 24 of 40.
10. AUC of plain attack against benign scripts at least 0.90.

Whatever the numbers, they are reported as they are, with any deviation listed in the report.
