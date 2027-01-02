# E11 round 6: protocol, fixed before any test recording

Written and pushed before the test recordings, the rootkit runs, the product run and the busy-host run of this round.
Every test set is scored once; the numbers are reported as they come, failed predictions included, with any deviation.

## What round 6 adds, and why

Round 5 showed that the secret-file rule catches Curing and RingReaper reading `/etc/shadow` on every path while
Falco's default rules see it only through system calls, but also that the behaviour model alone does not catch a
remote-controlled agent that steals one small file, and that a file not on the list passes (the `hostname` runs).
Round 6 adds three things. They were designed after round 5 and after reading how Curing and RingReaper work: the
agent family below is shaped on that knowledge, which is why every rootkit run is made anew.

1. **Refusal in the kernel** (`--enforce`, `src/bpf/sensor.bpf.c`): the BPF LSM hook on `file_open` refuses a file
   marked secret (EPERM) before it is open, whichever path asked, with three modes: `watched` (the watched processes),
   `all` (every program not on an allow list, `deadringer/allow.txt`), `audit` (report what `all` would refuse).
   The secret list covers more credential stores (`deadringer/places.py`).
2. **User data sent out** (`flows`, `deadringer/processes.py:user_flow`): an alarm when a process sends over an
   internet socket bytes it read from files of the user class, and its program was not seen doing so during
   calibration on the host. It is a rule for unknown programs: on the synthetic scripts, whose one program also runs
   benign backups and syncs, it is reported apart and not in the score.
3. **A model that knows remote control**: a C2 agent family (`agent`, and `agent-only`, a process that does nothing
   else) that checks in, waits for a command, reads one file and sends it; a benign `report` behaviour that reads a
   config file and sends it without being asked; and a feature `cmdflow:CLASS`, files read right after a message came
   in and then sent out.

## Training and the choice of model

Training data: round 4's training sets (as in r4/PROTOCOL.md) and the round-6 sets recorded with the round-6
workload, all on seeds no test set uses:

- VM (kernel 7.0.0-56): not used. Two jobs were started and stopped (below); the laptop recorded the same kinds far
  faster, so the VM was kept for the parity check. The planned sets were `r6_agent` (agent-only, levels none, slow,
  mimic, mmap; benign with report; seeds 8600001 to
  8600100), `r6_base` (random scripts, level none; 8700001 to 8700150), `r6_agentmix` (agent among other segments,
  levels none and mimic; 8800001 to 8800080). A first VM job with twice as many seeds was stopped after 50 minutes,
  before it had written anything: at that size it would have run past the VM's time limit. A second one was stopped
  too, because the `report` behaviour it recorded could hang on the queued io_uring paths (commit 39a4be6 fixes it):
  all round-6 training data comes from the fixed workload.
- Laptop (the authors' machine, kernel 7.3.11-arch1-2): `r6_laptop_agent` (agent-only, levels none, slow, mimic, mmap;
  benign with report; seeds 6600001 to 6600400), `r6_laptop_base` (random scripts; 6700001 to 6700600),
  `r6_laptop_agentmix` (agent among other segments, levels none and mimic; 6800001 to 6800300), recorded with
  `experiments/r6_laptop_train.sh` at commit 39a4be6. SHA-256 in `train.sha256`.

Candidates, in five folds by seed on the training data only (`experiments/strong.py check`, `check_cv.json`): LR+RF+XGB,
RF and XGB on the profile view. The choice follows rule B of r4/DECISIONS.md: the highest mean share caught at a 5%
benign alarm rate over the levels, among candidates whose alarms on ordinary programs at that threshold are at most
1%. LR+RF+XGB: 0.865, ordinary 0.43%; RF: 0.843, 0.00%; XGB: 0.858, 1.28% (excluded). **LR+RF+XGB**, trained on all
training data with the flow rule (`models/r6/detector-uncal.joblib`, 132,146 episodes of which 40,720 attacks, SHA-256
`7d3e56afcec6546b0535b6243e8d0747724f3d5c2fca8dcfcc77111f24337e06`). In the CV the agent families were
caught in 100% of their scripts at every level, because they come from the same generator as their training data;
the rootkit runs are the test that counts for them. The CV's weakest levels are, as in round 4, mimic (AUC 0.944)
and both (0.895).

The parity check (`parity/parity6.json`, VM, all four paths, the r4 model, seeds 8990001 on) found the live watcher's
score within 0.02 of the recording's in 58 of 64 scripts; the rest differ because the two runs of a script differ by a
few events (receives, renames), up to 0.15 on one benign script.

Calibration: `deadringer calibrate --fpr 0.05` on the benign scripts of `r6_calibration` (laptop, seeds 6960001 to
6960060), giving `models/r6/detector.joblib`. Calibration data is not test data; it is recorded with the test sets.

## Tests, each scored once

### T1. Recordings (laptop, `experiments/r6_laptop_test.sh`)

Seeds never used: `r6_test_agent` (agent-only, none, slow, mimic, mmap; 6910001 to 6910100), `r6_test_agentmix` (agent
among other segments, none and mimic; 6920001 to 6920060), `r6_test_adapt` (random families, none, slow, mimic, both,
mmap; 6930001 to 6930100), `r6_test_trunc` (none, truncate; 6940001 to 6940040), `r6_test_ordinary` (ordinary
programs, group test, seeds 7201 to 7208). Judged with `experiments/strong.py judge -m models/r6/detector.joblib
models/r4/mean-profile-cal.joblib`, at the calibrated threshold.

1. Agent-only attacks: caught in at least 90% of scripts at each of the levels none, slow, mimic and mmap.
2. Agent among other segments: caught in at least 90% at none and at mimic.
3. Random attacks at level none: AUC at least 0.97.
4. Random attacks: AUC at least 0.92 at mimic, 0.85 at both, 0.99 at mmap and at truncate.
5. Benign scripts flagged: at most 10%.
6. Ordinary programs flagged by the score: at most 1%.
7. Ordinary programs flagged by the flow rule, no program calibrated: at most 2%.

### T2. Refusal in the kernel

`sudo .venv/bin/python experiments/enforce_check.py` on the laptop (7.3.11), the lab VM (6.8.0-163) and the busy-host
guest (7.0.0-48).

8. 31 of 31 checks pass on each kernel where BPF LSM is active.

### T3. Curing and RingReaper (lab VM)

`experiments/rootkit_watched_r6.sh` with `MODEL=models/r6/detector.joblib`, ENFORCE=none and ENFORCE=watched for each
tool: four conditions (shadow, hostname, document, empty), 20 runs each, interleaved in blocks of five. Scored with
`experiments/rootkit_watched.py` with both models.

9. ENFORCE=none, each tool: shadow raises an alarm in at least 18 of 20 runs; document in at least 18 of 20 (the flow
   rule or the score); empty in at most 2 of 20.
10. ENFORCE=watched, each tool: the open of `/etc/shadow` is refused in at least 18 of 20 shadow runs, and no server
    log of a shadow run holds text of `/etc/shadow` (`root:`).
11. The score alone, the r6 model, each tool: an alarm on hostname in at least 10 of 20 runs, on empty in at most 2 of 20.
    (The wish of this round. Round 5's model reached 0 of 20.)

### T4. Products' scripts again (busy-host guest)

`products.py record deadringer` of round 5's scripts (seeds 8100001 on, as in r5/PROTOCOL.md) with the round-6 build,
compared with `-m models/r6/detector.joblib`; Falco and Tetragon are not recorded again.

12. The `/etc/shadow` probe alarms in 5 of 5 on each path; plain attacks at least 90%; benign at most 15% (score or
    secret rule); the `/etc/hostname` probe by the score in at most 2 of 5 on each path.

### T5. Busy host (busy-host guest, two hours)

`experiments/soak.py --per-process models/r6/detector.joblib` as in round 4 (r4/PROTOCOL.md), new seeds
(`--first-seed 8970001`), with `--levels mimic mmap truncate --probes 5`.

13. At most 1 false alarm per hour from the score and the secret rule in normal work, and at most 1 per hour from the
    flow rule; plain attack scripts flagged at least 90%; benign scripts flagged by the score and the secret rule at
    most 15% (the flow rule on the workload, which calibration does not see, is reported apart).

Whatever the numbers, they are reported as they are. A failed prediction stays failed; a fault in code or setup found
after a run is reported as a deviation, with the run kept.
