# Judging each process on its own: predictions

Written on 29 December 2026 before any process of `data/laptop_watch_big.jsonl.gz` was scored alone.

**What was seen before.** The idea was tried on the KVM guest's windows (`data/kvm_watch.jsonl.gz`,
`data/kvm_watch_build.jsonl.gz`) with models trained in the same guest. There the script's own process gave LR on the
object view an AUC of 0.94 beside fio (0.80 for the whole window) and 0.93 beside the compiler (0.72). Those two sets are
therefore development data. The laptop's windows were scored whole for the paper, never process by process.

**Test.** `experiments/per_process.py` on the laptop's 300 scripts (1,200 script windows) with the three models of the
soak test, trained on the laptop's `syscall` path and frozen: `lr-object` (main), `rf-object`, `lr-nocount`. One run.
The unit of the bootstrap is the script.

**Predictions**

- **P1.** Beside fio, the AUC of `lr-object` is higher on the script's own process than on the whole window: the 95%
  interval of the difference lies above 0.
- **P2.** Over all backgrounds, `lr-object` on the own process also beats `lr-nocount` on the whole window, the best
  LR variant of the paper for live windows: the interval lies above 0.
- **P3.** `lr-object` on the own process has a worst-path AUC of at least 0.88 over all backgrounds.

**What this cannot show.** The script's process is picked by what we know about it. How often other processes raise an
alarm is a question for the busy-host test, which has its own protocol.
