# E11 on a busy host: results

Run on 1 Jan 2027 on the KVM guest of the authors' laptop (Ubuntu 26.04.1, kernel 7.0.0-48-generic), by the
authors, with code at commit `3115e36` (branch `soak-fix`: PROTOCOL.md plus the fix in DEVIATIONS.md). Models and
their SHA-256 as in PROTOCOL.md, checked on the guest before the run. Judged once, against the predictions written
before it. Nothing below was tuned on this run.

Files: `summary.json` (what `soak.py` printed), `injections.jsonl` (the 228 scripts in the order they ran), the two
calibration logs, and `scripts.csv` (one row per script: the highest score of its own process, the threshold it was
held to, how many events that process had, and whether it opened the secret canary).

## The run was valid

2.0 hours of normal work, 240 calibration windows. The sensor saw the work throughout for both watchers. Of the 228
scripts, `own-mean-profile` saw 227 and `own-rf-object` 228. The one it missed is a connect probe on the syscall
path (seed 3000002) that ran for 15 ms; `rf-object` judged it with 363 events. Counted as not flagged, as the
protocol says.

## Predictions for `own-mean-profile`

| # | Prediction | Result | |
|---|---|---|---|
| 1 | At most 5 false alarms per hour | 1.0 per hour [0.1, 3.6], both on `clang` | held |
| 2 | Secret probes flagged in at least 18 of 20 | 20 of 20, on all four paths | held |
| 3 | Plain and connect probes flagged in at most 4 of 20 each | 0 of 20 and 0 of 20 | held |
| 4 | Plain attacks at least 28 of 40; benign at most 12 of 40 | 12 of 40; 0 of 40 | failed |
| 5 | mmap at least 28 of 40; wipes at truncate at least 6 of 8 | 3 of 40; 0 of 8 | failed |
| 6 | AUC at least 0.85 and above `own-rf-object` | 0.932 [0.869, 0.983]; `rf-object` 0.998 [0.985, 1.000] | failed |
| 7 | Mimic: no prediction for the total; exfiltrations and beacons missed | 5 of 40; exfiltrations 0 of 8 and beacons 0 of 8 | as expected |

Three held and three failed.

## What the run shows

The secret-file rule works on a busy host: every canary probe was flagged, on every path, io_uring included, and no
plain or connect probe was.

The profile model ranks scripts well but rarely reaches its threshold. Every script was held to the default
threshold of 0.5: no program named `workload` ran during calibration. All 40 benign scripts scored at most 0.107, and
33 of 40 plain attacks scored above that, but only 12 reached 0.5. The median score of a plain attack was 0.279.

By kind of attack (plain, mimic, mmap), `own-mean-profile` flagged no exfiltration (0 of 24) and no beacon (0 of
24) at any level. In the recorded test of round 2 it flagged 72% of plain exfiltrations.

`own-rf-object`, the detector of the paper, was the better alarm here: 39 of 40 plain attacks, 25 of 40 mmap, 10 of
40 mimic, 2 of 8 wipes at truncate, with 4 of 40 benign scripts and no false alarm in two hours. It has no secret-file
rule, so it flagged none of the canary probes.

## Not yet explained

Why the profile model's scores sit lower here than on the recordings of round 2 is not known. One candidate, not yet
tested: the model learned from whole recordings of a script made by `collect.py`, while the live watcher builds the
profile of one process from what `places.py` marks. If the two give different features for the same script, the
watcher sees something the model never learned from. Checking this is the next step, on new recordings, before any
new run. This run stands as it is.
