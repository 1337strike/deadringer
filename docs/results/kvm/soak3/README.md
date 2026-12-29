# Two hours on a busy host, each process judged on its own (v0.18.0)

`experiments/soak.py --per-process` in the KVM guest, run by Gemini (Google) as `PROTOCOL.md` says, once and with no
departure from it (`LOG.md`). `REPORT.md` is the report written with the run, `summary.json` its numbers, and
`scores.json` what `experiments/busy_host.py` makes of the logs of this run and of `../soak2`. The logs of normal work of
the two per-process models are gzipped.

| Main model `own-lr-object` | Predicted | Result | |
|---|---|---|---|
| H1: windows with a false alarm per hour | at most 14.4 | 2.0 (95% interval 0.5 to 5.1) | held |
| H2: AUC of attack above benign scripts | at least 0.80, interval above 0.5 | 0.936 [0.849, 1.000] | held |
| H3: runs flagged | at least 24 of 40 attack, at most 8 of 40 benign | 33 and 12 | **failed** on the benign runs |

For comparison, `lr-nocount` on whole windows raised 81 false alarms per hour (77 in `../soak2`), with an AUC of 0.708
[0.598, 0.812]. The gain in AUC is 0.229 [0.148, 0.318]. `own-rf-object` raised no false alarm in normal work, with an AUC
of 0.909 [0.801, 0.989]; it flagged 36 attack and 9 benign runs.

What to keep in mind:

- **The 40 runs per class are ten scripts on four paths.** The intervals above resample scripts. Those in `summary.json` and
  `REPORT.md` treat the runs as independent.
- **The low rate of false alarms holds for programs that calibration saw.** The harness ran `cat`, `date`, and `mv` with
  every script, and calibration had seen none of them: LR alarmed on every `mv`, RF on all three.
- The four false alarms of LR came from `pg_dump`, three of them with `postgres`, as the database grew.
- The local server of a script stands in for a remote host and is not counted. It alarmed in 37 of the 80 runs.
- With LR judged this way, all 60 recordings of the rootkit in `../../kvm_curing` alarm, also the 20 in which it only
  connected. This was not planned (`busy_host.py --model`).
