# E11, second round: report

Protocol: `PROTOCOL.md` (SHA-256 in `PROTOCOL.sha256`), pushed as `e8d51dd` before its first recording. Each model was
calibrated on `v2_calibration` (240 benign scripts, 5% false alarms) and scored once on the test (`strong.json`).

| File | SHA-256 |
| --- | --- |
| `v2_calibration.jsonl.gz` | `767d516a1f6f0b04325f602b2d800271fd3addeb8b70169cca722cd61d0b3a79` |
| `v2_test_adapt.jsonl.gz` | `ca5e6e19c434a196ef40ffc6bda340d984a477094d655ee390b1a003fcf53343` |
| `v2_test_trunc.jsonl.gz` | `16e1cbf035df11b1e542406e340d9076de5b3ca99823f2656d485d3c59c73bca` |
| `v2_ordinary.jsonl.gz` | `78d8d24bf8bf3682358028ea18473c1691db3b67d003d8b9e824b0d31879c740` |

## AUC [95% interval over seeds], and share caught at the calibrated threshold

| Level | `mean-profile` (LR+RF+XGB) | `lr-profile` | `rf-object` (paper) |
| --- | --- | --- | --- |
| none | 0.990 [0.981, 0.996], 95% | 0.985, 91% | 0.939, 81% |
| slow | 0.961 [0.935, 0.981], 88% | 0.944, 69% | 0.819, 46% |
| mimic | 0.837 [0.784, 0.881], 53% | 0.822, 52% | 0.655, 26% |
| both | 0.790 [0.729, 0.844], 44% | 0.768, 38% | 0.552, 12% |
| mmap | 1.000 [1.000, 1.000], 100% | 0.997, 98% | 0.776, 46% |
| truncate | 1.000 [1.000, 1.000], 100% | 1.000, 100% | 0.530, 2% |
| benign test scripts flagged | 6.6% [3.4, 10.4] | 3.2% | 11.4% |
| ordinary processes flagged | 0.0% of 1,592 | 0.0% | 1.0% |

`mean-profile` minus `rf-object`: none +0.051 [+0.034, +0.072], slow +0.141, mimic +0.182 [+0.125, +0.245], both +0.237
[+0.176, +0.302], mmap +0.224, truncate +0.470. Minus `lr-profile`: at most +0.022 at any level.

By family at the calibrated threshold, `mean-profile`: at none, exfil 72% (the first round's `lr-profile`: 44% at 5%);
at mimic, beacon 5%, exfil 6%, rewrite 53%, sweep 100%, wipe 100%.

## Predictions: all eight held

| # | Prediction | Result |
| --- | --- | --- |
| 1 | none: AUC >= 0.95, >= 85% caught | 0.990, 95% |
| 2 | mmap, truncate: >= 90% caught | 100%, 100% |
| 3 | minus `rf-object` at mimic, both: >= +0.05, interval above 0 | +0.182, +0.237 |
| 4 | mimic: 40% to 75%; exfil and beacon <= 30% each | 53%; 6%, 5% |
| 5 | ordinary processes flagged <= 2% | 0.0% |
| 6 | benign test scripts flagged <= 8% | 6.6% (interval up to 10.4%) |
| 7 | no ordinary process opens a secret file | 0 of 2,168 |
| 8 | minus `lr-profile` within -0.02 and +0.03 | +0.000 to +0.022 |

## Read this before using the numbers

- At mimic the exfiltration and the beacon stay undetected (6% and 5%): they run the code of a benign sync and fetch,
  to the same sink. The gain at mimic comes from the other three families.
- Prediction 6 held on its point estimate; its interval reaches 10.4%.
- The threshold was set on 240 benign scripts of the same machine. On another host, calibrate there.
- Everything is the script generator's sandbox and ordinary programs in one VM. The busy host with adaptive scripts and
  probes, and the public io_uring tools, are still to be run by the authors on their own machines.
