# RingReaper, a second public io_uring rootkit, in a KVM guest

Run by the authors on 30 December 2026 in the same guest as Curing (`deadringer-lab`, Ubuntu 24.04,
kernel 6.8.0-163-generic, BPF LSM), with RingReaper (MatheuZ, https://github.com/MatheuZSecurity/RingReaper,
MIT). RingReaper is a C post-exploitation agent that connects, receives commands, opens and reads files,
and sends them back through io_uring. The agent was built statically (`gcc agent.c -o agent -luring -O2 -s
-static`) with `SERVER_IP=127.0.0.1`, `SERVER_PORT=4443` and `RECONNECT_TIME=1`.

Three small Python servers took the place of RingReaper's own server, one per condition:

| Condition | The server sends | What the agent does |
| --- | --- | --- |
| `shadow` | `get /etc/shadow`, then `exit` | the attack |
| `hostname` | `get /etc/hostname`, then `exit` | the same actions on a harmless file |
| `empty` | `exit` | the same program, no file access |

20 runs each, in four blocks of five, the three conditions interleaved in each block, as for Curing.
`PROTOCOL_RR.md` holds the predictions; it was written and hashed (`PROTOCOL_RR.sha256`) before the first
run. Each run was recorded once with `deadringer run -o` and scored afterwards with
`experiments/rootkit_score.py` by the three models used for Curing, trained on the `syscall` path of the
laptop data (scikit-learn 1.10.0):

| Model file | SHA-256 |
| --- | --- |
| `rf-syscall.joblib` | `816163c422e6dd4f096d1191ae02312c597dc98701e8533189128a470ea41e69` |
| `rf-object.joblib` | `971edf078aeb65ab65978aaaca37bd47b97ea049a5f5978f29cd8a3eff31a582` |
| `lr-nocount.joblib` | `6904b06e2d55480ad0740f8230e5c5ff8ee7d6cb5eac5cc0d481c190045e3bda` |

```
python experiments/rootkit_score.py docs/results/kvm_ringreaper rf-syscall.joblib rf-object.joblib lr-nocount.joblib
```

## Results (threshold 0.5)

| Model | shadow | hostname | empty |
| --- | --- | --- | --- |
| RF, syscall view | 0.265, 0 of 20 alarms | 0.265, 0 of 20 | 0.270, 0 of 20 |
| RF, object view | 0.510, 20 of 20 | 0.510, 20 of 20 | 0.530, 20 of 20 |
| LR, object view without counts | 0.119, 0 of 20 | 0.119, 0 of 20 | 0.110, 0 of 20 |

Against the predictions:

- The syscall view does not alarm in any condition: held.
- The object view does not tell `/etc/shadow` from `/etc/hostname`: held.
- The object view alarms on file reads and not on bare connections: **failed**. RF alarms on all 60 runs and
  scores the bare connection slightly higher (0.53 against 0.51), both barely above 0.5. LR without counts
  scores file reads above bare connections, as with Curing, but far below the threshold.

## Read this before using the numbers

- **The 20 runs of each condition are identical.** Event sequence, objects and processes are the same in
  all 20 recordings of a condition, and `shadow` equals `hostname`. A static C binary talking to 127.0.0.1
  behaves the same every time, so this is expected, but it means the 60 runs hold two distinct inputs.
  The tests in `ringreaper_tests.csv` (Mann-Whitney, Fisher's exact, Holm-adjusted) are therefore
  computed but carry no information: a p-value near 0 between identical copies says nothing. The paper
  reports the alarm counts and scores only.
- **The server logs are empty** (all 60 files are 0 bytes), so they do not show what reached the server.
  The recordings show the agent's `u:OPENAT`, `u:READ` and `u:SEND` after the command in the `shadow` and
  `hostname` runs and none of them in the `empty` runs.
- `SHA256SUMS` lists the files under the path they were recorded at, `results/ringreaper_proper/`.
  `runs.csv` uses the same path.
- The single trial run before this protocol (with RingReaper's own server) is not kept here.
