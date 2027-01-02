# E11, fourth round: results on the recordings

Judged once, on 2 January 2027, against PROTOCOL.md as committed in `e30381c` before any test recording existed
(SHA-256 in PROTOCOL.sha256). The one later change to PROTOCOL.md is the line that gives the SHA-256 of
`mean-profile-cal`, as the protocol said it would be. Full numbers: `strong.json`. No recording was dropped; the
`awk` activity of the ordinary programs ended with status 1 in all 8 seeds, as in rounds 2 and 3, and its processes
were kept.

Threshold of `mean-profile-cal`: 0.621, set by `deadringer calibrate --fpr 0.05` on the 240 benign scripts of
`r4_calibration`. Test: 560 benign scripts and 2,320 attack scripts of 140 seeds on four paths, 2,880 setup processes,
and 1,706 processes of ordinary programs.

## Predictions

| # | Prediction | Result | |
|---|---|---|---|
| 1 | Level none: AUC at least 0.95; at least 80% caught at the calibrated threshold | 0.984 [0.968, 0.996]; 96% | held |
| 2 | mmap and truncate: at least 90% caught at 5% each | 100% and 100% | held |
| 3 | mimic: exfiltrations and beacons at most 25% each at 5% | 20% and 5% | held |
| 4 | Ordinary programs at the calibrated threshold: at most 1% | 0.0% of 1,706 | held |
| 5 | Calibrated: 2% to 10% of benign test scripts; setup processes at most 1% | 11.2% [6.6, 16.4]; 0.0% of 2,880 | failed |
| 6 | Against round 3's `rf-profile-cal`: AUC at slow higher, interval above zero | +0.072 [+0.037, +0.107] | held |

Five held. Prediction 5 failed: the threshold set on 240 benign calibration scripts flagged 11.2% of the benign test
scripts, not the 5% it aimed at. The calibration set is small for a 5% quantile, and the threshold of 0.621 sits among
many benign scores (25.9% of benign scripts score above 0.5).

## By level (AUC of attack against benign scripts; share caught at the calibrated threshold)

| Level | `mean-profile-cal` (round 4) | caught | `rf-profile-cal` (round 3) | `rf-object` (paper) |
|---|---|---|---|---|
| none | 0.984 | 96% | 0.969 | 0.897 |
| slow | 0.962 | 91% | 0.891 | 0.718 |
| mimic | 0.843 | 62% | 0.816 | 0.669 |
| both | 0.798 | 56% | 0.764 | 0.514 |
| mmap | 1.000 | 100% | 0.980 | 0.765 |
| truncate | 1.000 | 100% | 0.932 | 0.484 |

The difference from round 3 has a 95% interval above zero at slow, mmap and truncate; at none, mimic and both it is
positive but the interval reaches below zero. From `rf-object`, above zero at every level.

## What it means

Byte sizes, more data and the laptop's recordings make the profile model stronger where round 3 was weak: slow attacks
(AUC 0.891 to 0.962), mmap and truncate (perfect on this test). Plain exfiltrations are caught at 70% at the 5%
threshold (50% in round 3). Exfiltrations and beacons that run the code of the benign sync and fetch stay mostly
undetected (20% and 5%); this round does not change that limit.

The sequence models did not beat the model above in cross-validation (LSTM 0.801, Transformer 0.695, against 0.810) and
were not tested here. The calibrated threshold flags more benign scripts than it should; the busy-host run uses it as
locked and will show how it behaves there.
