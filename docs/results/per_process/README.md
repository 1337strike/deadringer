# Live windows judged process by process

`experiments/per_process.py` scores every live window twice with the same frozen model: whole, and on the events of the
script's own process alone. Models: the three of the soak test, trained on the laptop's `syscall` path only.

AUC over all paths, and on the worst path. The gain is own process minus whole window, with a 95% interval from a
bootstrap over scripts.

| Windows | Model | Whole | Worst path | Own process | Worst path | Gain |
|---|---|---|---|---|---|---|
| laptop, 300 scripts | `lr-object` | 0.857 | 0.849 | 0.946 | 0.943 | +0.089 [+0.058, +0.123] |
| laptop, 300 scripts | `rf-object` | 0.853 | 0.840 | 0.902 | 0.893 | +0.049 [+0.016, +0.082] |
| laptop, 300 scripts | `lr-nocount` | 0.908 | 0.904 | 0.912 | 0.905 | +0.005 [-0.010, +0.021] |
| KVM guest, 300 scripts | `lr-object` | 0.863 | 0.851 | 0.943 | 0.934 | +0.080 [+0.052, +0.113] |
| KVM guest, 300 scripts | `rf-object` | 0.832 | 0.821 | 0.917 | 0.900 | +0.086 [+0.052, +0.122] |
| KVM guest, 300 scripts | `lr-nocount` | 0.897 | 0.890 | 0.910 | 0.901 | +0.013 [-0.003, +0.029] |
| KVM guest beside a compiler, 100 scripts | `lr-object` | 0.885 | 0.879 | 0.947 | 0.940 | +0.062 [+0.028, +0.101] |
| KVM guest beside a compiler, 100 scripts | `rf-object` | 0.845 | 0.823 | 0.918 | 0.905 | +0.072 [+0.025, +0.126] |
| KVM guest beside a compiler, 100 scripts | `lr-nocount` | 0.900 | 0.889 | 0.919 | 0.907 | +0.019 [-0.006, +0.046] |

The predictions in `PROTOCOL.md` were fixed before the laptop windows were scored this way. All three held:

- **P1**: beside fio the gain of `lr-object` is +0.024 [+0.010, +0.040].
- **P2**: over all backgrounds it beats `lr-nocount` on whole windows by +0.038 [+0.021, +0.056].
- **P3**: its worst-path AUC is 0.943 (at least 0.88 was predicted).

The two sets of the guest had been used to develop the idea, with other models, so only the laptop's is a test.

The operation counts help again once a process is alone: in whole windows they include the background, which is why the
paper recommends LR without them there. Nothing here measures alarms on other processes; the busy-host test does.
