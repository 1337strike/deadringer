# Round 7: decisions fixed before the numbers they use

1. **Which training data** (00:01, 3 January 2027): round 4's training sets, round 6's laptop sets and round 7's
   laptop sets (`r7_laptop_{beacon,exfil,rewrite,mixed}`, seeds 6510001 to 6540200, the disguised attacks round 6
   missed most). No test set of any round.
2. **Early alarms** (00:15, before the second CV): round 6's model scores a remote-controlled agent low until its
   process is nearly over (in the VM, 0.08 to 0.11 until 75% of its events, 0.55 at the end), so `--respond kill`
   comes too late. Candidate: the same LR+RF+XGB also trained on the first 33% and 66% of every training recording
   (`--prefixes 0.33 0.66`). Rule: it is taken if, in the five folds, its mean share caught at 5% on whole recordings
   is at most 0.01 below the candidate without prefixes, and ordinary programs alarm at most 1%; otherwise the one
   without. Either way rule B of round 4 picks among LR+RF+XGB, RF and XGB first.
3. **Threshold**: calibrated on each host it guards (`experiments/r7_calibrate_host.sh`), never carried from another.
4. **Flow rule**: `after-connect` (reads before the first connect or send do not count).
