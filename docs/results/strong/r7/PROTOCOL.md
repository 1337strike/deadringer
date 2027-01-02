# E11 round 7: protocol, fixed before any test of this round

Pushed before the test recordings, the calibrations on the hosts, the rootkit runs, the product runs and the soak of
this round. Each test is scored once and reported as it comes, failures included, with every deviation.

## What round 7 changes, and why

Round 6 (r6/) failed where it fails most often: a threshold calibrated on the laptop let 75% to 90% of benign scripts
alarm on the busy host, while the ranking stayed good (AUC 0.98 to 0.995); Curing's idle client alarmed because it
read its own config in a home folder; the allow list could not tell apart two names of one multi-call binary; the
disguised beacon, exfil and rewrite were still missed; and the score rose only at the end of a process, too late to
stop it. Round 7:

1. **Calibrates on the host it guards** (`experiments/r7_calibrate_host.sh`): 240 benign scripts recorded on that
   host, threshold at 5% of them. No threshold is carried from another host.
2. **Allows programs by the path they are executed by** (BPF `on_exec_trust`), so a multi-call binary's names differ.
3. **Kills** (`--respond kill`): the kernel kills a process it refuses a secret file (`sensor kill`); the watcher kills
   a process at its first alarm.
4. **Counts user data sent out only after the first connect** (`flows: after-connect`).
5. **Trains on more disguised attacks** (r7_laptop_*, DECISIONS.md item 1) and, if DECISIONS.md item 2 allows, on the
   early shares of each recording, so the score rises while a process runs.

## The model

Training data: DECISIONS.md item 1 (`train.sha256`). Rule B picked LR+RF+XGB (CV 0.838; ordinary 0.55%); DECISIONS.md
item 2 took the form trained also on the first 33% and 66% of each recording (CV 0.832; ordinary 0.27%). So
`models/r7/detector-uncal.joblib`: LR+RF+XGB on the profile view, prefixes 0.33 and 0.66, flow rule `after-connect`,
SHA-256 `328c0d3693f782da1147374a641343b0012d6d61baeec80d59de76ee07194eb8` (151,346 episodes, 47,720 attacks). Each host calibrates it (`r7_calibrate_host.sh`, seeds below): the alarm threshold at 5% of 240
benign scripts, the kill threshold at 1% of them seen at 33%, 66% or their end (DECISIONS.md item 5).

## Tests (`experiments/r7_host_tests.sh laptop|lab|guest`)

Calibration seeds: laptop 6961001 to 6961060, lab VM 6962001 to 6962060, busy-host guest 6963001 to 6963060.

### T1, laptop: recordings

`test_agent` (agent-only; none, slow, mimic, mmap; seeds 6911001 to 6911100), `test_agentmix` (none, mimic; 6921001
to 6921060), `test_adapt` (random families; none, slow, mimic, both, mmap; 6931001 to 6931100), `test_trunc` (none,
truncate; 6941001 to 6941040), `test_ordinary` (seeds 7301 to 7308). Judged with `strong.py judge` at the laptop's
calibrated threshold; predictions 3 and 4 on `test_adapt` alone.

1. Agent-only caught in at least 90% at each of none, slow, mimic, mmap.
2. Agent among other segments: at least 90% at none and at mimic.
3. Random attacks at none: AUC at least 0.97.
4. Random attacks: AUC at least 0.88 at mimic, 0.82 at both, 0.99 at mmap and at truncate.
5. Benign scripts flagged: at most 10%.
6. Ordinary programs flagged by the score: at most 1%.
7. Ordinary programs flagged by the flow rule (after-connect, nothing calibrated): at most 2%.
8. Seen at 66% of their events, agent-only attacks at level none: caught in at least 80%.

### T2, every host: refusal in the kernel

`experiments/enforce_check.py` (39 checks: round 6's 31, two names of one file, and kill).

9. 39 of 39 on the laptop (7.3.11), the lab VM (6.8.0-163) and the busy-host guest (7.0.0-48).

### T3, lab VM: Curing and RingReaper

`experiments/rootkit_watched_r7.sh` with the lab's model, for each tool: ENFORCE=none RESPOND=none, and
ENFORCE=watched RESPOND=kill; conditions shadow, hostname, empty, and document for RingReaper (for Curing too if a
`server-document` exists, see r6/DEVIATIONS.md item 2); 20 runs each. Scored with `rootkit_watched.py`.

10. No enforcement: shadow alarms in at least 18 of 20, document in at least 18 of 20, empty in at most 2 of 20, each tool.
11. ENFORCE=watched RESPOND=kill: the open of `/etc/shadow` is refused in at least 18 of 20 shadow runs and no server
    log holds its text, each tool.
12. The score alone: hostname alarms in at least 10 of 20, empty in at most 2 of 20, each tool.
13. RESPOND=kill, RingReaper: the watcher kills the agent in at least 10 of 20 hostname runs and in at most 2 of 20
    empty runs.

### T4, busy-host guest: Falco, Tetragon and deadringer on new product scripts

`products.py record falco|tetragon|deadringer --first-seed 8200001 -n 50 --levels mimic mmap truncate --probes 5`
(1,060 scripts each), compared once with the guest's model.

14. deadringer: `/etc/shadow` probe 5/5 on each path; plain attacks at least 90%; benign at most 15% (score or secret);
    `/etc/hostname` probe by the score at most 2/5 on each path.
15. Falco, default rules: `/etc/shadow` probe at least 4/5 on syscall and at most 1/5 on each io_uring path; at most 5%
    of attack scripts. Tetragon: file and network events for every script on every path.

### T5, busy-host guest: two hours

`soak.py --per-process` with the guest's model, `--first-seed 8980001`, as in round 6.

16. At most 1 false alarm per hour from the score and the secret rule, and at most 1 per hour from the flow rule;
    plain attack scripts at least 90%; benign scripts flagged by the score and the secret rule at most 15%.

Whatever the numbers, they are reported as they are; a fault found after a run is a deviation, with the run kept.
