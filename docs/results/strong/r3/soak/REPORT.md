# E11, third round, on a busy host

Run on 1 January 2027 from 22:20 (UTC+7) on the KVM guest of the authors' laptop (Ubuntu 26.04.1, kernel
7.0.0-48-generic), by the authors, with code of branch `round3` and the command of `../PROTOCOL.md`. SHA-256 of
`rf-profile-cal` checked on the guest before the run (f187cda1…). Judged once against predictions 7 to 10 of that
protocol. A first attempt stopped at calibration because the model file had not been copied to the guest; it recorded
nothing and was kept as `soak_r3_nomodel` on the guest.

Files: `summary.json`, `injections.jsonl`, the two calibration logs, and `scripts.csv` (per script: the highest score of
its own process and its threshold under each model, and whether it opened the secret canary).

## The run was valid

2.0 hours of normal work after 240 calibration windows; the sensor saw the work throughout under both watchers; both
saw all 228 scripts. Every script under `rf-profile-cal` was held to its calibrated threshold of 0.740, and under
`rf-object` to 0.5.

## Predictions for `own-rf-profile-cal`

| # | Prediction | Result | |
|---|---|---|---|
| 7 | At most 5 false alarms per hour; secret probes at least 18 of 20; plain and connect probes at most 4 of 20 each | 0 per hour [0, 1.8]; 20 of 20; 0 and 0 of 20 | held |
| 8 | Plain attacks at least 26 of 40; benign scripts at most 6 of 40 | 27 of 40; 0 of 40 | held |
| 9 | mmap attacks at least 24 of 40 | 30 of 40 | held |
| 10 | AUC of plain attack against benign scripts at least 0.90 | 0.897 [0.810, 0.967] | failed |

Three held and one failed, by 0.003.

## Beside the paper's detector

| Flagged | `rf-profile-cal` | `rf-object` |
|---|---|---|
| plain attacks | 27 of 40 | 35 of 40 |
| mimic | 17 of 40 | 6 of 40 |
| mmap | 30 of 40 | 19 of 40 |
| wipes at truncate | 5 of 8 | 3 of 8 |
| secret probes | 20 of 20 | 0 of 20 |
| benign scripts | 0 of 40 | 0 of 40 |
| false alarms in 2 hours | 0 | 0 |

By kind of attack, `rf-profile-cal` flagged no exfiltration at level none (0 of 8) or mimic (0 of 8), where
`rf-object` flagged 5 and 1 of 8. `rf-profile-cal` flagged every sweep and wipe at none and mimic (32 of 32), where
`rf-object` flagged 18 of 32.

## Compared with round 2 on the same host

On the busy host, the round-2 model flagged 12 of 40 plain attacks, 5 of 40 at mimic, 3 of 40 at mmap and 0 of 8 wipes
(`../../soak/REPORT.md`). Recorded the way the watcher sees them, the model of this round flags 27, 17, 30 and 5.

## Seen afterwards, not tested

The two detectors miss different attacks. Counting a script as flagged when either one (or the secret rule) flags it
would have flagged 36 of 40 plain attacks, 21 of 40 at mimic, 33 of 40 at mmap, 8 of 8 wipes and 0 of 40 benign scripts
on this run. This is read off the data after the fact, so it is no result; it would need its own protocol and run.
