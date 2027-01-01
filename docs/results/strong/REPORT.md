# E11 report: a stronger detector, judged once

Protocol: `PROTOCOL.md` (SHA-256 in `PROTOCOL.sha256`), committed and pushed as `0349b1c` before the first test
recording. Test recordings: VM, kernel 7.0.0-56, all hooks; each model was scored on them once
(`experiments/strong.py judge`, output `strong.json`).

| Test file | SHA-256 |
| --- | --- |
| `strong_test_adapt.jsonl.gz` | `8edb15cc75422aa3b1bfd461e3db590b53eb4a727122c15215a4659c8d137de7` |
| `strong_test_trunc.jsonl.gz` | `4ce1cc09360668e2be2915cd3d397a74a2e6a3ca4c4d0981699b7db6596c99dd` |
| `ordinary_test.jsonl.gz` | `36623b4f4a4289fc8b4465055955dcf8b18dac391a5be3885bcec2b113c22f46` |

## AUC against the benign test scripts [95% interval over seeds], and share caught at 5% false alarms

| Level | `lr-profile` (main) | `rf-profile` | `rf-object` (paper) | `lr-object` (paper) |
| --- | --- | --- | --- | --- |
| none | 0.973 [0.954, 0.987], 91% | 0.984, 93% | 0.946, 71% | 0.969, 85% |
| slow | 0.949 [0.920, 0.972], 76% | 0.949, 78% | 0.856, 44% | 0.876, 63% |
| mimic | 0.835 [0.784, 0.882], 52% | 0.856, 57% | 0.689, 20% | 0.688, 14% |
| both | 0.792 [0.736, 0.846], 44% | 0.814, 47% | 0.604, 11% | 0.611, 6% |
| mmap | 0.990 [0.974, 0.999], 98% | 0.998, 99% | 0.806, 40% | 0.875, 56% |
| truncate | 0.999 [0.996, 1.000], 100% | 0.999, 100% | 0.459, 1% | 0.468, 5% |
| ordinary processes at 0.5 | 0.1% (2 of 1,638) | 0.0% | 1.4% | 14.9% |
| benign scripts at 0.5 | 13.0% | 11.1% | 17.0% | 13.0% |

`lr-profile` minus `rf-object` in AUC: none +0.027 [+0.011, +0.045], slow +0.093 [+0.058, +0.131], mimic +0.147
[+0.082, +0.215], both +0.188 [+0.117, +0.261], mmap +0.184 [+0.135, +0.233], truncate +0.540 [+0.444, +0.633].
Against `rf-profile`, no interval excludes 0 except mmap (-0.008 [-0.018, -0.001]).

## Predictions

| # | Prediction | Result | |
| --- | --- | --- | --- |
| 1 | none: AUC >= 0.95 | 0.973 | held |
| 2 | mmap and truncate: >= 90% caught | 98%, 100% | held |
| 3 | minus `rf-object` at mimic and both: >= +0.05, interval above 0 | +0.147, +0.188 | held |
| 4 | mimic: 40% to 75% caught; exfil and beacon at most 30% each | 52%; 6%, 1% | held |
| 5 | ordinary test processes at 0.5: <= 2% | 0.1% | held |
| 6 | benign test scripts at 0.5: <= 10% | 13.0% | **failed** |
| 7 | no ordinary test process opens a secret file | 0 of 2,218 | held |

## Read this before using the numbers

- **At mimic the exfiltration and the beacon are not detected** (6% and 1%). They run the code of a benign sync and fetch;
  the gain at mimic comes from the other three families. No detector of behaviour can separate identical code.
- **Prediction 6 failed.** At the default threshold 0.5, 13% of benign scripts alarm. On a host the threshold comes
  from calibration (`calibrate`, or one per program with `--per-process`), not from 0.5.
- **Plain exfiltration is weak too:** 44% caught at level none, against 71% for the old RF.
- The two ordinary processes that alarmed belong to the activity `truncate` (truncating copies, then deleting them).
- 1,638 of the 2,218 ordinary processes had the 50 events that `watch` needs before it judges; the secret rule looks at all.
- All attacks are the script generator's, in its sandbox, on 127.0.0.1. Nothing here is a real attack, a busy host, or the
  public io_uring tools. Those are left to the authors (PROTOCOL.md).

## Deviations

- PROTOCOL.md says the ordinary test has 21 activities; `experiments/ordinary.py` holds 20. A counting error in the text,
  found after the test; the recordings are of the 20 that the script held when the protocol was committed.
