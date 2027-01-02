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

## Results of the rules (01:20)

- Rule B (check_cv.json): LR+RF+XGB 0.838, ordinary 0.55%; RF 0.808, 0.00%; XGB 0.836, 1.82% (excluded). LR+RF+XGB.
  The added disguised attacks changed little: caught at mimic, beacon 0.15 (round 6's CV 0.11), exfil 0.27 (0.26),
  rewrite 0.59 (0.56).
- Item 2 (check_cv_prefixes.json): with prefixes 0.832, ordinary 0.27%: 0.006 below, within 0.01. **Taken.** When only
  the first 33% of a process is seen, the whole-recording threshold catches 56% to 77% of attacks by level, but also
  flags 34% of benign scripts (66%: 50% to 87%, benign 15%).

5. **A stricter threshold to kill at** (01:20, before any test): since early views of benign scripts score high, a
   watcher that kills at the alarm threshold would kill many benign programs. Calibration on a host also sets
   `kill_threshold` (`deadringer calibrate --kill-fpr 0.01`): the score at which at most 1% of the host's benign
   calibration scripts would be killed at 33%, 66% or the end of their events. The kernel's kill of a process refused a
   secret file, and the kill on the secret and flow rules, do not use it.
6. **Checked before the protocol, in the VM, not a test** (01:50): with a model whose threshold was set to 0.01, the
   watcher killed the first process above it, so the kill path works. It judges every 0.2 s a process with at least
   50 events, so a process that ends within a fraction of a second can end before it is judged; implants that wait
   for commands live longer. Nothing was changed after this check.
