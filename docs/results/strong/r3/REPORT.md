# E11, third round: results on the recordings

Judged once, on 1 January 2027, against PROTOCOL.md as committed in `b614cc4` before any test recording existed
(SHA-256 in PROTOCOL.sha256). The one later change to PROTOCOL.md is the line that gives the SHA-256 of
`rf-profile-cal`, as the protocol said it would be. Full numbers: `strong.json`. No recording was dropped.

Threshold of `rf-profile-cal`: 0.740, set by `deadringer calibrate --fpr 0.05` on the 240 benign scripts of
`r3_calibration`. Test: 560 benign scripts and 2,320 attack scripts of 140 seeds on four paths, 2,880 setup processes,
and 1,720 processes of ordinary programs.

## Predictions

| # | Prediction | Result | |
|---|---|---|---|
| 1 | Level none: AUC at least 0.93; at least 75% caught at 5% | 0.964 [0.945, 0.981]; 85% | held |
| 2 | mmap at least 75% at 5%; truncate at least 40% | 93%; 72% | held |
| 3 | mimic: exfiltrations and beacons at most 20% each at 5% | 11% and 5% | held |
| 4 | Ordinary programs at 0.5: at most 2% of processes | 0.0% of 1,720 | held |
| 5 | Calibrated: 2% to 10% of benign test scripts; setup processes at most 1% | 4.1% [1.3, 7.7]; 0.0% of 2,880 | held |
| 6 | `mean-profile` (round 2): AUC at none below that of `rf-profile` | 0.891 against 0.964, difference +0.073 [+0.037, +0.111] | held |

All six held.

## By level (`rf-profile-cal`; AUC of attack against benign scripts, share caught at the calibrated threshold)

| Level | AUC | Caught (calibrated) | `mean-profile` AUC | `rf-object` AUC |
|---|---|---|---|---|
| none | 0.964 | 82% | 0.891 | 0.907 |
| slow | 0.917 | 69% | 0.784 | 0.727 |
| mimic | 0.785 | 39% | 0.722 | 0.615 |
| both | 0.777 | 38% | 0.637 | 0.536 |
| mmap | 0.982 | 89% | 0.891 | 0.802 |
| truncate | 0.949 | 58% | 0.994 | 0.491 |

The difference in AUC from `rf-object` has a 95% interval above zero at every level; from `mean-profile`, at every
level but mimic (+0.063 [−0.012, +0.142]) and truncate, where `mean-profile` is higher (−0.045 [−0.079, −0.016]).

## What it means

Recorded the way the watcher sees them, scripts lose the marks that let round 2 tell them from ordinary programs.
Round 2's model drops on these recordings (AUC 0.891 at none, against 0.99 on the old ones), and so does the paper's
`rf-object` at every adaptive level. The model trained on such recordings does better than both at most levels, flags no
ordinary process and no setup process, and its calibrated threshold held on new benign scripts.

What it still misses: exfiltrations and beacons that run the code of the benign sync and fetch (mimic, both), and plain
exfiltrations are caught at 50% at the 5% threshold. These are the same weaknesses as before; this round does not fix
them.

The busy-host run of the protocol (predictions 7 to 10) comes next and is reported apart.
