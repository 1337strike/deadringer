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

MODEL CHOICE, FILLED IN FROM THE CV BEFORE THIS FILE IS PUSHED.

## Tests (`experiments/r7_host_tests.sh laptop|lab|guest`)

SEEDS AND PREDICTIONS, FILLED IN BEFORE THIS FILE IS PUSHED.
