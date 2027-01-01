# E11 protocol: a stronger detector, judged once on new recordings

Written on 1 January 2027, before any test recording below existed. Nothing here changes after the first test
recording; any deviation is listed under "Deviations" in REPORT.md.

## What is tested

- `lr-profile`: LR on the `profile` view (deadringer/ops.py: counts of object life cycles by directory class, reads before
  a send, operation counts), with the mapping and truncation hooks. **The main model.**
- `rf-profile`: the same with RF.
- `rf-object`, `lr-object`: the object view of the paper, trained on `laptop_train_hooks` (all paths), for comparison.

The main model was chosen before this protocol by cross-validation on training data only (`check.json`), by a rule set
before that run: the highest mean share of attacks caught at 5% false alarms over the six attack levels, among models
that flag at most 1% of ordinary processes at a score of 0.5. LR 0.825, RF 0.802; XGB flagged 1.4% and was out.

Training data: laptop_train_hooks, strong_base, strong_adapt, strong_trunc, laptop_mmap_seen (train stage),
laptop_truncate_seen (train stage), ordinary_train (processes with at least 50 events). Nothing of it is used in the test.

## Test recordings (VM, kernel 7.0.0-56, all hooks, new seeds)

- `strong_test_adapt.jsonl.gz`: `adaptive.py record --levels none slow mimic both mmap -n 100 --first-seed 2400001`,
  every path; benign scripts of the same seeds.
- `strong_test_trunc.jsonl.gz`: `--levels none truncate -n 40 --first-seed 2450001`.
- `ordinary_test.jsonl.gz`: `ordinary.py --group test -n 8 --first-seed 5001`: 21 activities that are **not** in training
  (perl, xz, bzip2, zip, node, ruby, wget, nc, openssl, awk, split, dd, truncate, cpio, jq, make), process by process.

Seeds of training: 70001-81000, 2100001-2100250, 2200001-2200150, 2250001-2250040, 980001-990100, ordinary 1-14.

## Measures

Per level: AUC of attack against benign scripts of the test, with a 95% interval over seeds; share caught at the
threshold that lets 5% of the benign test scripts alarm; shares by family. Ordinary programs: share of processes at
score >= 0.5, with a 95% interval over activities. Differences in AUC between `lr-profile` and each other model, with
95% intervals over seeds (experiments/strong.py judge).

## Predictions

1. `lr-profile` at level none: AUC >= 0.95.
2. `lr-profile` at levels mmap and truncate: at least 90% caught at 5%.
3. `lr-profile` minus `rf-object`, AUC at levels mimic and both: at least +0.05, 95% interval above 0.
4. `lr-profile` at level mimic: between 40% and 75% caught at 5%. The exfiltration and the beacon run the code of the benign
   sync and fetch there, so at most 30% of each of those two is caught: this one is predicted to fail by design.
5. Ordinary test programs: at most 2% of processes at score >= 0.5 for `lr-profile`.
6. Benign test scripts: at most 10% at score >= 0.5 for `lr-profile`.
7. No ordinary test process opens a file listed as secret (deadringer/places.py), so the secret rule raises no alarm there.

Left to the authors, on their own machines, under a protocol of their own: the two-hour busy host with adaptive
scripts and probes (`soak.py --levels ... --probes`), and new runs of the public io_uring tools.

## Models

```
e9b277e3688d60b953b2b9c2472ce0d6b5e13cef3a869d7435c985feda0d027e  lr-object.joblib
54904551b49b864fcaa546bab57c43ba9dc2f915b1440af1abf7b56f63db1f3c  lr-profile.joblib
2aaf54a2cda4f96779be585fd105136fc94b5f21fd972d3c5c6e67da20fc7444  rf-object.joblib
dcf91c8a81469357c0973de74fce3f2cefc5a0675bb567cfc684b04743844659  rf-profile.joblib
```
