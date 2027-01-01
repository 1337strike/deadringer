# E11, second round: the weaknesses of the first round, judged once on new recordings

Written on 1 January 2027, before any recording below existed. The first round (`../REPORT.md`) is not changed.

## What changed, and on what it was decided

Decided on training data only (`../check2.json`, cross-validation as in the first round), with the first round's rule:
the highest mean share caught at 5% false alarms over the six levels, among models that flag at most 1% of ordinary
processes at 0.5. LR+RF+XGB (the mean of their scores) 0.829, LR+RF 0.827, LR 0.825, RF 0.802. The gain is small.

1. `mean-profile`: the mean of LR, RF and XGB on the profile view, the same training data as `lr-profile`.
2. The threshold no longer is 0.5. It is set on the host where the model runs, from benign scripts recorded there for
   calibration alone (`deadringer calibrate --data ... --fpr 0.05`). The first round's failed prediction 6 came from a
   threshold of 0.5 on a machine the model had not seen.

Not changed, because no detector of behaviour can: at level mimic the exfiltration and the beacon run the code of the
benign sync and fetch, to the same sink. The plain exfiltration differs from the benign sync only in how many files it
reads, how often it stats them, and whether it lists the configuration folder.

## Recordings (VM, kernel 7.0.0-56, all hooks, seeds never used before)

- calibration: `deadringer collect -n 60 --first-seed 2600001 --mmap --truncate`; only its benign scripts are used.
- test: `adaptive.py record --levels none slow mimic both mmap -n 100 --first-seed 2500001`, and
  `--levels none truncate -n 40 --first-seed 2550001`.
- ordinary programs: `ordinary.py --group test -n 8 --first-seed 6001`. These 20 activities were in the first round's test
  (other seeds); nothing was tuned on them.

## Predictions (`mean-profile` unless named; "calibrated": at the threshold set on the calibration recordings)

1. level none: AUC >= 0.95, and at least 85% caught calibrated.
2. levels mmap and truncate: at least 90% caught calibrated.
3. `mean-profile` minus `rf-object` in AUC at mimic and both: at least +0.05, 95% interval above 0.
4. level mimic: 40% to 75% caught calibrated; exfil and beacon at most 30% each (predicted to fail by design).
5. ordinary processes flagged calibrated: at most 2%.
6. benign test scripts flagged calibrated: at most 8%.
7. no ordinary process opens a secret file.
8. `mean-profile` minus `lr-profile` in AUC: within -0.02 and +0.03 at every level (no real gain expected).

## Models

```
54904551b49b864fcaa546bab57c43ba9dc2f915b1440af1abf7b56f63db1f3c  lr-profile.joblib
738a8e9d4bd7855395fa44af63b28c1b589bc7579094adde820f6aad2adb54af  mean-profile.joblib
2aaf54a2cda4f96779be585fd105136fc94b5f21fd972d3c5c6e67da20fc7444  rf-object.joblib
```
