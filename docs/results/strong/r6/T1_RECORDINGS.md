# Round 6, T1 and T2 (laptop): recordings and refusal, scored once

Recorded by the authors on the laptop (kernel 7.3.11-arch1-2) with `experiments/r6_laptop_test.sh` at commit f4e0a75,
after PROTOCOL.md was pushed. Hashes: `test.sha256` (checked on arrival). Calibration on the 240 benign scripts of
`r6_calibration`: threshold **0.169** (`models/r6/detector.joblib`, SHA-256
`0187a28781f8387fafc64c182f75cc2b46bd4316b828716a62f2fd9ef3e3a788`). Judged once with `experiments/strong.py judge`
(`test/strong.json`); the numbers per test file, which predictions 1 to 4 name, are in `test/by_file.json`.

## Predictions

| # | prediction | result | |
|---|---|---|---|
| 1 | agent-only caught ≥ 90% at none, slow, mimic, mmap | 400/400 at each level | **held** |
| 2 | agent among other segments ≥ 90% at none and mimic | 240/240 at each | **held** |
| 3 | random attacks, level none: AUC ≥ 0.97 | 0.991 (`r6_test_adapt`) | **held** |
| 4 | random attacks: AUC ≥ 0.92 mimic, ≥ 0.85 both, ≥ 0.99 mmap and truncate | mimic **0.915**, both 0.893, mmap 1.000, truncate 1.000 | **failed** (mimic) |
| 5 | benign scripts flagged ≤ 10% | 120/1200 = 10.0% [6.7%, 13.4%] | held, at the bound |
| 6 | ordinary programs flagged by the score ≤ 1% | 0.54% of 1,484 processes | **held** |
| 7 | ordinary programs flagged by the flow rule, nothing calibrated, ≤ 2% | **7.3%** | **failed** |
| 8 | `enforce_check.py` 31/31 on the laptop's kernel | 31/31 on 7.3.11 | held (the lab VM and the busy host follow) |

Prediction 4: with the attacks of all test files pooled, mimic reaches AUC 0.972, because the agent scripts are
easy; on the random families alone (`r6_test_adapt`) it is 0.915. The protocol names the random attacks, so it failed.
The mimic forms of beacon, exfil and rewrite remain what the model misses (caught 18%, 29%, 31% at the calibrated
threshold over the pooled files), as in round 4.

Prediction 7: every process that the flow rule flagged is `wget --post-file` (108 of 124 of that activity; none of
the 19 other activities): it uploads a file of the user's, which is what the rule is for. A program seen doing so in
calibration is left alone; this test calibrated none, as the protocol says. So the rule cannot run uncalibrated on a
host where uploads are normal.

Also reported, not predicted:

- The flow rule on the synthetic scripts, whose one program (`workload`) is never calibrated here, flags 776 of 1,200
  benign scripts (they back up and sync user files to the sink): as planned, it is not part of the script numbers
  above, which are the score's.
- Round 4's model (`mean-profile-cal`, threshold 0.621) on these recordings flags 73% of the benign scripts and ranks
  attacks no better than chance (AUC 0.41 to 0.59): the round-6 workload's benign scripts (with `report`, and drawn
  anew) are outside what it learned. Its numbers say nothing about round 4's test, which used round 4's workload.

## Deviations

- `experiments/ordinary.py` could not run three activities on the laptop in all eight seeds: `nc` and `nc_file` (exit
  127: nc is not installed) and `awk` (exit 1). The test holds the runs that did record (nc 16 processes, nc_file 48,
  awk 32); nothing was recorded again.
- A text pasted by accident into the terminal that ran the test script reached no recording (the script does not read
  its input); the test files' hashes match.
