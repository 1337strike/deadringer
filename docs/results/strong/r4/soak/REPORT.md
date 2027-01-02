# E11, fourth round, on a busy host

Run on 2 January 2027 from 12:55 (UTC+7) on the KVM guest of the authors' laptop (Ubuntu 26.04.1, kernel
7.0.0-48-generic), by the authors, with code of branch `round4` and the command of `../PROTOCOL.md`; SHA-256 of
`mean-profile-cal` checked on the guest before the run (57c272a8…). Judged once against predictions 7 to 10.

Deviation: a first start ran outside tmux and was stopped during calibration, before any script ran, so that the run
would survive a dropped connection; it was kept as `soak_r4_nottmux` on the guest. The run below was started again with
the same command and seeds.

Files: `summary.json`, `injections.jsonl`, the calibration logs, and `scripts.csv` (per script: the highest score of its
own process and its threshold under each of the three models, and whether it opened the secret canary).

## The run was valid

2.0 hours of normal work after 240 calibration windows; the sensor saw the work throughout under all three watchers.
`mean-profile-cal` saw 224 of the 228 scripts; the four it missed (a benign script on uring, a wipe at truncate on
sqpoll, a connect probe on syscall, a wipe at mimic on uringq) count as not flagged. `rf-profile-cal` saw 227 and
`rf-object` 226.

## Predictions for `own-mean-profile-cal`

| # | Prediction | Result | |
|---|---|---|---|
| 7 | At most 5 false alarms per hour; secret probes at least 18 of 20; plain and connect probes at most 4 of 20 each | 0 per hour [0, 1.8]; 20 of 20; **plain 20 of 20**, connect 0 of 20 | failed |
| 8 | Plain attacks at least 30 of 40; benign scripts at most 6 of 40 | 39 of 40; 4 of 40 | held |
| 9 | mmap at least 30 of 40; mimic at least 12 of 40 | 40 of 40; 19 of 40 | held |
| 10 | AUC of plain attack against benign scripts at least 0.93 | 0.997 [0.985, 1.000] | held |

Three held. Prediction 7 failed on the plain probes: every one scored 0.89, above the threshold of 0.621. The plain
probe connects, reads 1 KiB of a file in a config folder that is not marked secret, and sends it. With byte sizes, the
model sees bytes read from a config file and then sent, which is what an exfiltration does; the probe was meant as a
control for the secret-file rule, not as benign behaviour, but the protocol counted it as a false alarm and so does
this report.

## The three detectors on the same run

| Flagged | round 4 (`mean-profile-cal`) | round 3 (`rf-profile-cal`) | paper (`rf-object`) |
|---|---|---|---|
| plain attacks | 39 of 40 | 30 of 40 | 36 of 40 |
| mimic | 19 of 40 | 16 of 40 | 11 of 40 |
| mmap | 40 of 40 | 35 of 40 | 22 of 40 |
| wipes at truncate | 7 of 8 | 6 of 8 | 0 of 8 |
| secret probes | 20 of 20 | 20 of 20 | 0 of 20 |
| plain probes | 20 of 20 | 0 of 20 | 0 of 20 |
| benign scripts | 4 of 40 | 4 of 40 | 0 of 40 |
| false alarms in 2 hours | 0 | 0 | 1 (`bash`) |
| AUC, plain attack against benign | 0.997 | 0.935 | 0.979 |

By kind of attack, round 4 flagged 7 of 8 plain exfiltrations (round 3: 3 of 8; paper: 5 of 8) and every beacon,
exfiltration, rewrite and sweep at mmap. At mimic it flagged 2 of 8 exfiltrations and no beacon, like the others.

## What it means

On a busy host, the round-4 detector catches more of every kind of attack than round 3 and than the paper's detector,
with no false alarm in two hours of ordinary work. The cost is benign scripts (4 of 40, as the calibration on
recordings foretold) and any process that reads a config file and sends it, as the plain probes did. Attacks that run
the code of the benign sync and fetch remain mostly undetected.
