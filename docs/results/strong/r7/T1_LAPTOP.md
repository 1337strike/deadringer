# Round 7, T1 and T2 on the laptop, scored once

Run by the authors with `experiments/r7_host_tests.sh laptop` (kernel 7.3.11-arch1-2), model
`models/r7/detector-uncal.joblib` (328c0d36…) calibrated on 240 benign scripts of this laptop (seeds 6961001 to
6961060): alarm at **0.664**, kill at **0.839** (`laptop.joblib`, 7d49c1b1…; `T1/laptop.joblib.calibration.log`).
Hashes of the test files: `T1/test.sha256`. Judged once (`T1/strong.json`, `T1/by_file.json`).

| # | prediction | result | |
|---|---|---|---|
| 1 | agent-only ≥ 90% at none, slow, mimic, mmap | 400/400 at each | **held** |
| 2 | agent among other segments ≥ 90% at none and mimic | 240/240 at each | **held** |
| 3 | random attacks at none: AUC ≥ 0.97 | 0.971 | **held**, by 0.001 |
| 4 | random attacks: AUC ≥ 0.88 mimic, ≥ 0.82 both, ≥ 0.99 mmap and truncate | mimic **0.877**, both 0.852, mmap 0.999, truncate 0.999 | **failed** (mimic, by 0.003) |
| 5 | benign scripts flagged ≤ 10% | 37/1200 = 3.1% [1.3%, 5.1%] | **held** |
| 6 | ordinary programs flagged by the score ≤ 1% | 0.54% of 1,491 | **held** |
| 7 | ordinary programs flagged by the flow rule ≤ 2% | **7.2%**, all `wget --post-file` (108/124) | **failed** |
| 8 | agent-only at none, seen at 66% of its events: ≥ 80% | 400/400 | **held** |
| 9 | enforce_check 39/39 on this kernel | 39/39 | **held** |

Compared with round 6 on the same kind of test: benign scripts flagged fell from 10.0% to 3.1% at the host's own
threshold, with plain attacks at none caught 368/400 and every agent script caught.

Prediction 7: reading only after the first connect did not spare `wget --post-file`, which reads the file it posts
after it has connected; uploading a user file is what the rule is for, so without calibration on the host it stays.
Prediction 4: the disguised forms of beacon, exfil and rewrite are still what the model misses (caught 31%, 35%, 53%
at mimic over the pooled files), as in round 6; the added training data did not change that (DECISIONS.md).

Early: at 33% of their events the host's threshold catches 39% to 76% of attacks by level and flags 19% of benign
scripts; at 66%, 51% to 86% and 9%. The kill threshold (0.839) is there for this.

Deviation: as in round 6, `nc`, `nc_file` and `awk` could not run in every seed of the ordinary programs (nc is not
installed); the test holds the runs that did record.
