# Round 6, T4 and T5: the busy-host guest, scored once

Run by the authors on the busy-host guest (`deadringer-kvm`, Ubuntu 26.04.1, kernel 7.0.0-48-generic) from a copy of
commit 3d1ca11 (`git archive origin/round6`; the guest's repository is not a git checkout), with
`models/r6/detector.joblib` (SHA-256 0187a287…). Hashes of the files: `soak/SHA256SUMS`.

## T4: round 5's product scripts again, deadringer only

`products.py record deadringer -n 50 --first-seed 8100001 --levels mimic mmap truncate --probes 5`, compared once
with round 5's Falco (alerts re-joined, r5/PRODUCTS.md) and Tetragon recordings of the same scripts
(`products/products_r6.json`). Scripts alarmed on, of 50 per path (probes: of 5); `dr_score` is the score alone,
`dr_flow` the flow rule alone, reported apart.

| kind | Falco | deadringer r6 (score or secret) | score alone | flow rule |
|---|---|---|---|---|
| attack, each path | 0/50 | 50/50 | 50/50 | 36/50 |
| attack mimic, each path | 0/50 | 49/50 | 49/50 | 36/50 |
| attack mmap, each path | 0/50 | 50/50 | 50/50 | 36/50 |
| attack truncate, each path | 0/50 | 50/50 | 50/50 | 25/50 |
| benign | 0/50 | **37 to 38/50** | 37 to 38/50 | 25/50 |
| probe `/etc/shadow` | 5/5 on syscall, 0/5 on each io_uring path | 5/5 on each path | 5/5 | 0/5 |
| probe `/etc/hostname` | 0/5 | **5/5** | 5/5 | 0/5 |
| probe connect only | 0/5 | 5/5 | 5/5 | 0/5 |

Tetragon logged file and network events for every script on every path, as in round 5, and raises no alarm.

12. Shadow probe 5/5 on each path: held. Plain attacks ≥ 90%: 200/200, held. Benign ≤ 15%: **150/200 (75%), failed**.
    Hostname probe by the score ≤ 2/5: **5/5 on each path, failed**. Prediction 12 failed.

## T5: two hours on the busy host

`soak.py --per-process models/r6/detector.joblib models/r4/mean-profile-cal.joblib --hours 2 --windows 240 --scripts 10
--levels mimic mmap truncate --probes 5 --first-seed 8970001`: 228 of 228 scripts seen, the sensor never went blind.
Attack scripts rotate over six families (DEVIATIONS.md, item 4). `soak/summary.json`; alarms split by cause in
`soak_parts.json`.

| | round 6 | round 4's model, same run |
|---|---|---|
| false alarms in normal work | 1 in 2.0 h = 0.5/h [0.01, 2.8] (git) | 1 (git) |
| of them by the flow rule | 0 | 0 |
| plain attacks (score or secret) | 40/40 | 38/40 |
| mimic | 40/40 (AUC 0.83) | 27/40 |
| mmap | 40/40 | 39/40 |
| truncate | 8/8 | 8/8 |
| benign scripts (score or secret) | **36/40** | 16/40 |
| probes: secret / plain / connect | 20 / 20 / **20** of 20 | 20 / 20 / 0 of 20 |
| attacks above benign scripts | AUC 0.983 [0.945, 1.000] | 0.819 |

13. At most 1 false alarm per hour in normal work from the score and the secret rule: 0.5/h, held; at most 1 per
    hour from the flow rule: 0, held; plain attacks ≥ 90%: 40/40, held; benign scripts flagged by the score and the
    secret rule ≤ 15%: **36/40 (90%), failed**. Prediction 13 failed.

## What the failures are

The round-6 model ranks the busy host's scripts well (T4: AUC 0.995 for plain attacks, 0.877 for mimic; T5: 0.983),
but its threshold does not travel. It was calibrated on the laptop's benign scripts (0.169, T1, where 10% of benign
test scripts passed it); on the guest, the benign scripts of the product run have a median score of 0.347, and 5% of
them would need a threshold of 0.689 (reported, not used). So on this host almost every script of the workload, the
hostname and connect probes included, scores above 0.169. Round 4's model, calibrated on the test VM's recordings,
flags 16 of 40 benign scripts in the same run: less, but the same drift. A threshold must be calibrated on the host it
guards; round 7 makes that the rule.
