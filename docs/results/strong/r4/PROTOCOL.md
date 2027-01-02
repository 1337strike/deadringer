# E11, fourth round: byte sizes, three times the data, the laptop's recordings and sequence models

Written on 2 January 2027, before any test recording below existed. Rounds 1 to 3 are not changed.

## What changed since round 3

- The sensor records how many bytes each file read and write asks for (`fentry/rw_verify_area`, which every read and
  write passes through, by syscall or io_uring) and each send gives (`socket_sendmsg`): `sensor sizes`. The profile
  view adds bytes read and written per directory class, bytes sent, and bytes sent after being read from each class.
  Gate: `parity.py --from-exec --sizes` on 56 new scripts (seeds 4820001 on): the recorded and the watched score of a
  script differ by a median of 0.0000001 and by at most 0.045 (`../parity/parity4.json`).
- Training data three times that of round 3 on the emulated machine, and recordings on the authors' laptop (KVM guest,
  kernel 7.0.0-48-generic) made the same way, all from exec with byte sizes, seeds never used before:
  emulated `r4_base` (5100001-5100900), `r4_adapt` (5200001-5200360), `r4_trunc` (5250001-5250120),
  `r4_ordinary_train` (seeds 101-130); laptop `r4_laptop_base` (6100001-6100300), `r4_laptop_base2` (6300001-6301500),
  `r4_laptop_adapt` (6200001-6200120), `r4_laptop_adapt2` (6400001-6400600), `r4_laptop_trunc` (6250001-6250040),
  `r4_laptop_trunc2` (6450001-6450200), `r4_laptop_ordinary_train` (301-310, 401-440). 99,346 episodes in all.
- Candidates include detectors on other views, sequence models (LSTM and Transformer on the objdir view, trained on an
  NVIDIA A100 in Google Colab by the authors with the same folds, `notebooks/deadringer_round4_seq.ipynb`), and the
  higher score of two detectors (`deadringer/combined.py`).
- The limit on ordinary programs in the rule that picks the model is taken at the 5% threshold, not at 0.5
  (`DECISIONS.md`, written before this cross-validation).

## The choice of model (done before this protocol)

Five folds on all training data (`check_all.json`, `check_seq.json`, together in `check_final.json`). Rule: the highest
mean share caught at 5% over the six levels, among models that flag at most 1% of ordinary processes at that threshold.

| Candidate | Mean caught at 5% | Ordinary at 5% |
|---|---|---|
| LR+RF+XGB (profile) | **0.810** | 0.41% |
| max(LR+RF+XGB, LSTM@objdir) | 0.807 | 0.00% |
| XGB | 0.803 | 1.55% (over the limit) |
| max(RF, LSTM@objdir) | 0.802 | 0.00% |
| LSTM@objdir | 0.801 | 0.00% |
| LR | 0.799 | 0.49% |
| max(LR+RF+XGB, RF@object) | 0.792 | 0.20% |
| RF | 0.789 | 0.00% |
| Transformer@objdir | 0.695 | 0.00% |
| RF@object | 0.632 | 0.00% |

The model is **`LR+RF+XGB`** on the profile view with byte sizes, trained on all of the above.

Models (SHA-256):

- `models/r4/mean-profile.joblib` b4876cc540a949439286f8c9e71acd021aed7ec2a4949b86a0c476e9648aae2e (this round)
- `models/r3/rf-profile-cal.joblib` f187cda1b4396c5636e8169c1523dcb64b350c2a1660974c33d8ff197710569b (round 3)
- `models/strong2/rf-object.joblib` 2aaf54a2cda4f96779be585fd105136fc94b5f21fd972d3c5c6e67da20fc7444 (the paper's)

## Test recordings (emulated machine, all hooks and byte sizes, from exec, new seeds)

- calibration: `adaptive.py record --from-exec --sizes --mmap --truncate --stage calibration --levels none -n 60
  --first-seed 5600001`; its benign scripts set the threshold of `mean-profile-cal` (`deadringer calibrate --fpr 0.05`).
- `--levels none slow mimic both mmap -n 100 --first-seed 5400001`, and `--levels none truncate -n 40 --first-seed 5450001`.
- ordinary programs: `ordinary.py --sizes --group test -n 8 --first-seed 7101`.

Judged once with `strong.py judge`, setup processes apart, `mean-profile-cal` against the two models above.

## Predictions for `mean-profile-cal` on the recordings

1. Level none: AUC at least 0.95; at least 80% caught at the calibrated threshold.
2. mmap and truncate: at least 90% caught at 5% each.
3. mimic: exfiltrations and beacons caught at 5% in at most 25% each (they run the code of the benign sync and fetch).
4. Ordinary programs at the calibrated threshold: at most 1% of processes.
5. At the calibrated threshold: 2% to 10% of the benign test scripts; at most 1% of setup processes.
6. Against round 3's `rf-profile-cal` on these recordings: AUC at level slow higher, with the 95% interval of the
   difference above zero.

## Busy host, after the test (run by the authors on their laptop)

    sudo .venv/bin/python experiments/soak.py --per-process models/r4/mean-profile-cal.joblib models/r3/rf-profile-cal.joblib \
         models/strong2/rf-object.joblib -o results/soak_r4 --user USER --hours 2 --windows 240 --scripts 10 \
         --levels mimic mmap truncate --probes 5 --first-seed 3000201

The SHA-256 of `mean-profile-cal` is added to this file after the calibration, before the run, with nothing else
changed.

`models/r4/mean-profile-cal.joblib` 57c272a8f74a6818bba2f4dae32df75886e13517418d87eced5916fd439ff1f4 (threshold 0.621,
set on the 240 benign scripts of the calibration recordings; added after the calibration, before the busy-host run). Predictions for `own-mean-profile-cal`:

7. At most 5 false alarms per hour; secret probes in at least 18 of 20; plain and connect probes in at most 4 of 20 each.
8. Plain attacks in at least 30 of 40; benign scripts in at most 6 of 40.
9. mmap attacks in at least 30 of 40; mimic in at least 12 of 40.
10. AUC of plain attack against benign scripts at least 0.93.

Whatever the numbers, they are reported as they are, with any deviation listed in the report.
