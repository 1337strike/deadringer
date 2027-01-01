# E11 on a busy host: protocol

Written on 1 January 2027, before the runs. The authors run it on their laptop's KVM guest, as the two-hour runs of
`docs/results/kvm/soak3`. Models: `mean-profile` and `rf-object` of `../v2/PROTOCOL.md` (same SHA-256), judged process
by process; `soak.py` calibrates each on 20 minutes of the work before the two hours.

## Rehearsal (not a result)

    sudo .venv/bin/python experiments/soak.py --per-process models/strong2/mean-profile.joblib models/strong2/rf-object.joblib \
         -o results/soak_rehearsal --user USER --hours 0.05 --windows 20 --scripts 1 --levels mimic --probes 1 --first-seed 3900001

Only checks that everything runs. Its numbers are not reported and nothing is changed because of them, except a fault
that stops the run, which is then written down under Deviations in the report.

## The run

    sudo .venv/bin/python experiments/soak.py --per-process models/strong2/mean-profile.joblib models/strong2/rf-object.joblib \
         -o results/soak_strong --user USER --hours 2 --windows 240 --scripts 10 --levels mimic mmap truncate --probes 5 \
         --first-seed 3000001

Step 3 then holds, on every path, 10 benign and 10 attack scripts, 10 of each at mimic and mmap, the wipes at truncate,
and 5 probes of each kind (secret, plain, connect). Seeds 3000001 to 3000010 were never used.

## Predictions, for `own-mean-profile`

1. Normal work: at most 5 false alarms per hour.
2. Probes that open the secret canary: flagged in at least 18 of 20 (the rule, every path).
3. Probes that open the plain file, and those that only connect: flagged in at most 4 of 20 each.
4. Plain attack scripts: flagged in at least 28 of 40. Benign scripts: at most 12 of 40.
5. mmap attacks: at least 28 of 40. Wipes at truncate: at least 6 of 8.
6. AUC of plain attack against benign scripts (own process): at least 0.85, and above that of `own-rf-object`.
7. At mimic, no prediction for the total; the exfiltrations and beacons among them are expected to be missed.
