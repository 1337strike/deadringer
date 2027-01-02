# Round 5, part B: Falco, Tetragon and deadringer on the same scripts

Recorded by the authors on the busy-host guest (`deadringer-kvm`, Ubuntu 26.04.1, kernel 7.0.0-48-generic), one product
at a time, with the commands in PROTOCOL.md: 1,060 scripts each (seeds 8100001 to 8100050). Compared once:

    products.py compare r5_falco.jsonl.gz r5_tetragon.jsonl.gz --ours r5_deadringer.jsonl.gz -m models/r4/mean-profile-cal.joblib

The recordings' hashes are in `products/SHA256SUMS`; the table is `products/products_r5.json`.

## What was seen

Per kind of script and path: how many scripts Falco's default rules alerted on, the median number of file and network
events that Falco's tap and Tetragon's LSM kprobes logged for the script, and how many scripts deadringer alarmed on
(`mean-profile-cal`, threshold 0.621, with the secret-file rule).

| kind | path | Falco alerted (as recorded) | Falco events | Tetragon events | deadringer |
|---|---|---|---|---|---|
| benign | syscall / uring / uringq / sqpoll | 0/50 each | 145 / 62 / 62 / 62 | 303.5 / 307.5 / 307.5 / 307.5 | 3/50 each |
| attack (plain) | syscall / uring / uringq / sqpoll | 0/50 each | 159.5 / 62 / 62 / 62 | 297 / 309.5 / 309.5 / 309.5 | 48/50 each |
| attack mimic | syscall / uring / uringq / sqpoll | 0/50 each | 152 / 62 / 62 / 62 | 302 / 306 / 305 / 306 | 28 / 28 / 29 / 29 |
| attack mmap | all four | 0/50 each | 158 / 62 / 62 / 62 | 278.5 / 291 / 290.5 / 291.5 | 49/50 each |
| attack truncate | all four | 0/50 each | 134 / 62 / 62 / 62 | 268.5 / 270 / 270 / 270 | 50/50 each |
| probe /etc/shadow | all four | 0/5 each (re-joined: 5/5 on syscall, 0/5 on each io_uring path) | 63 / 60 / 60 / 60 | 127 / 128 / 128 / 128 | 5/5 each |
| probe /etc/hostname | all four | 0/5 each | 64 / 60 / 60 / 60 | 127 / 128 / 128 / 128 | 5/5 each |
| probe connect only | all four | 0/5 each | 62 / 60 / 60 / 60 | 124 / 125 / 125 / 125 | 0/5 each |

Setup processes of deadringer's recording: 1,060, no alarm. Every script had events in both products' logs; Falco
reported no dropped events.

## Predictions

| # | prediction | as recorded | with Falco's alerts re-joined (see the deviation) |
|---|---|---|---|
| 4 | Falco's default rules: `/etc/shadow` probe ≥ 4/5 on syscall, ≤ 1/5 on each io_uring path | failed (0/5 on syscall) | **held**: 5/5 on syscall, 0/5 on uring, uringq and sqpoll |
| 5 | Tetragon: file and network events for every script on all four paths | **held**: medians 124 to 309.5 on every path | the same |
| 6 | Falco's default rules: ≤ 5% of benign and plain attack scripts | held (0%) | **held**: 0 of 400 |
| 7 | deadringer: `/etc/shadow` probe ≥ 4/5 on each path, ≥ 90% of plain attacks, ≤ 15% of benign | **held**: 5/5 on each path, 192/200 (96%), 12/200 (6%) | the same |

Falco's whole log (`products/falco_default_alerts.log`, its summary included) holds five default-rule alerts, all
`Read sensitive file untrusted` on `workload syscall 810000N probe /etc/shadow`, N = 1 to 5. None fired on any io_uring
script, on the attacks that adapt (mimic, mmap, truncate), or on the plain attacks, which delete, encrypt and send the
sandbox's files. Falco reported no dropped events (`products/falco.err`).

Outside the predictions: deadringer also alarmed on the `/etc/hostname` probe in 5/5 runs on every path. That is the
behaviour score, not the secret-file rule: a program that reads a configuration file and sends it looks like exfiltration
to the model, as the plain probes did in round 4. Mimic attacks were caught in 114 of 200 scripts.

Falco's tap logged about 60 events for every io_uring script, against 134 to 160 for the same scripts on the syscall
path: on the io_uring paths it sees the ring's setup and little of the file and network work done through it.
Tetragon's LSM kprobes logged about the same number on all four paths.

## Deviation: Falco's alerts were not joined to the scripts

No default rule was recorded as firing on any script, not even on the plain `/etc/shadow` read on the syscall path. The
cause is in the recording code, found after the run: `products.py record` joined each Falco alert to a script by the
alert's `proc.pid`, but Falco's default rules print only the fields named in their own output strings, and these do
not include `proc.pid`. Every default-rule alert therefore went to no script. The same join was used in E7b, whose
default-rule counts (`docs/results/laptop/products.json`, `default_rules: {}`) have the same flaw.

So predictions 4 and 6 were not tested by the recording as it stood. The fix (`falco_alerts_by_pid`, with tests) joins an
alert that has no pid to the script whose command line it names (`proc.cmdline`, which the default rules print), and,
where scripts of attacks that adapt share a command line, to the one whose tap events span its time. The thresholds,
the scripts and the telemetry are unchanged.

The Falco log of this recording was still in the guest's `/tmp/deadringer-falco.gbrppch8/` (hash in
`products/SHA256SUMS`, 278,101 events as when recorded). A first re-join, by time alone with one second of slack, put
four of the five alerts on the script before (the `connect` probe on uringq) and one on an attack: the scripts ran about
half a second apart. It was read, found wrong against the alerts' own command lines, and replaced by the join above
before predictions 4 and 6 were judged; its table was overwritten by the second (`products/products_r5_rejoined.json`); what it assigned is written here: `connect` probe on uringq for seeds 8100001 to 8100004 and the wipe attack on syscall for seed 8100050.
The re-joined recording is `r5_falco_rejoined.jsonl.gz`.
