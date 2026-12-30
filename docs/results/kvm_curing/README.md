# Curing, a real io_uring rootkit, in a KVM guest

Run by the authors in a guest on the laptop (Ubuntu 24.04, kernel 6.8, BPF LSM), with ARMO's Curing.
Three servers send the client a different command list: read `/etc/shadow`, read `/etc/hostname`, or
nothing. 20 runs each, in four interleaved blocks of five; `PROTOCOL.md` was written and hashed first.
`experiments/curing_record.sh` made the recordings. Each run is recorded once with `deadringer run -o` and scored afterwards by three models trained on the
`syscall` path of the laptop data (`experiments/rootkit_score.py`).

`server_logs/` are the servers' logs with the file contents that Curing sent back removed; `SHA256SUMS`
is for the logs as recorded. An earlier attempt is not kept: an old server still held the port, so all
clients talked to it.

| Model | shadow | hostname | empty | file read vs. connect only |
| --- | --- | --- | --- | --- |
| RF, syscall view | 0 of 20 alarms | 0 | 0 | AUC 0.39 to 0.52, not significant |
| RF, object view | 20 of 20 | 20 | 20 | AUC 0.94 and 0.95, but every run alarms |
| LR, object view without counts | 0 of 20 | 1 | 0 | AUC 1.00 ($p_\mathrm{Holm} < 10^{-6}$) |

No model tells `/etc/shadow` from `/etc/hostname` (all $p > 0.88$).
