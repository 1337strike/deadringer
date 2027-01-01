# deadringer

Code for *Dead Ringers: Silent Syscalls, Visible Objects*. Repository: https://github.com/1337strike/deadringer

**Same program, same work, different ring.** A *dead ringer* is an exact lookalike. This
tool records lookalikes: a program that does its I/O through system calls, and the same
program doing it through `io_uring`. Then it asks whether a learned host intrusion
detector still recognises them, trains detectors that do, and runs them on a live host.

What is in it:

- **eBPF sensor** for system calls, `io_uring` requests and LSM hooks; it follows child
  processes and knows which file or socket each event touched (`build/sensor`).
- **Paired workload generator**: one seeded script on four I/O paths: `syscall`,
  `uring`, `uringq` (8 requests in flight) and `sqpoll` (a kernel thread submits).
- **Four views** of a recording and fourteen detectors: classic (LR, RF, linear SVM,
  XGBoost, PCA then LR), anomaly detectors that learn only normal behaviour (STIDE,
  Isolation Forest, DeepLog), and sequence models (CNN, GRU, LSTM, Transformer, and BERT
  pretrained as a masked language model on the traces).
- **PCA and factor analysis** of recordings: does the I/O path or the behaviour drive the
  variation?
- **Deployment**: `train` saves a model, `detect` scores one program, `watch` scores a
  running process every few seconds, `calibrate` sets its alarm threshold from normal work on the host.
  `train --view object_nocount --detector LR` is the detector the live results favour.
- **Experiments**: real programs (fio, qemu-img, PostgreSQL 18), seven public datasets
  from 2013 to 2026 with an audit and a role for each, the audited actions of human pentesters
  (CasinoLimit), and 2021-2025 Linux malware traces.
- **Colab**: [`notebooks/deadringer_run_all.ipynb`](notebooks/deadringer_run_all.ipynb) does everything heavy in one
  unattended run; [`notebooks/deadringer_colab.ipynb`](notebooks/deadringer_colab.ipynb) does it section by section;
  [`notebooks/deadringer_retrain.ipynb`](notebooks/deadringer_retrain.ipynb) asks whether retraining repairs the public datasets (no GPU).

[`EXPERIMENTS.md`](EXPERIMENTS.md) says what to run where, step by step.

![Accuracy by I/O path](docs/results/paired/accuracy_by_path.png)

## Install (Arch Linux)

```bash
sudo pacman -S --needed base-devel clang libbpf bpf python-scikit-learn python-scipy \
    python-matplotlib python-pytest python-joblib
make && make sensor
python -m deadringer check
make test
```

Needs x86-64, Linux 6.0 or later with BTF, and `bpf` in `/sys/kernel/security/lsm` for
the eBPF sensor. Without it, `--sensor tracefs` records system calls and `io_uring`
requests, but not the objects they touch.

## Commands

Run them as `python -m deadringer COMMAND`.

| Command | What it does | Root |
|---|---|---|
| `check` | is this machine ready? | no |
| `demo` | fresh scripts on four paths, scored live | yes |
| `run -- CMD` | record any program; how much of its I/O is hidden from syscall monitors? | yes |
| `collect -n N` | record a paired dataset | yes |
| `evaluate TRAIN --test TEST` | every detector, view, path and test | no |
| `train DATA... -o M` | train and save a model | no |
| `detect -m M -- CMD` | score one program with a saved model | yes |
| `watch -m M --pid P` | score a running process and its children every few seconds | yes |
| `watch --per-process`, `calibrate --per-process` | the same, but each process is judged on its own, against a threshold of its own program | yes |
| `calibrate -m M --pid P` or `--data D` | set the alarm threshold from normal work on this host | live: yes |
| `simulate PATH benign\|attack` | one script for a live demonstration, then clean up | no |
| `explore DATA...` | PCA and factor analysis: what drives the variation between episodes? | no |
| `bench` | cost of the sensor per read; real hardware only | yes |

Experiment scripts:

| Script | What it does |
|---|---|
| `experiments/real_programs.py` | record, analyse and evaluate fio, qemu-img and PostgreSQL 18 on both I/O paths, optionally with scripts beside them |
| `experiments/ablation.py` | what makes the object view work: the LSM hooks, the grouping by object, or losing the order |
| `experiments/cross_machine.py` | train on one machine, test on the other; and the same with an attack family that training never held |
| `experiments/public_data.py` | fetch, audit, rewrite, validate, evaluate seven public datasets |
| `experiments/linuxhids26.py` | stream-convert the 2026 dataset (70 GB unpacked) to compact traces |
| `experiments/malware_exposure.py` | stream the 2021-2025 Linux malware traces and measure what could move to `io_uring` |
| `experiments/casinolimit.py` | how many of the audited actions of human pentesters (CasinoLimit, RAID 2025) could move to `io_uring` |
| `experiments/run_all.py` | everything that needs a GPU or a fast network, side by side, resumable, within a number of hours |
| `experiments/deep_models.py` | CNN, GRU, LSTM, Transformer, BERT, DeepLog, SVM and XGBoost on everything above (GPU) |
| `experiments/rules.py` | rule baselines: syscall rate rules (Falco-style), the same rules on LSM hooks (Tetragon-style), and the io_uring_setup rule |
| `experiments/products.py` | Falco and Tetragon themselves on the same scripts: what each sees, its default rules, and detectors on its telemetry |
| `experiments/adaptive.py` | an adaptive attacker: lower dose, benign life cycles, both, file mappings, or truncation; and retraining on it |
| `experiments/paper.py` | tables (LaTeX rows) and figures of the paper, straight from the result files |
| `experiments/overhead.py` | throughput of fio with the sensor off, idle and recording; repeated, with intervals |
| `experiments/curing_record.sh` | records ARMO's Curing under three command lists, in an isolated VM only (root) |
| `experiments/strong.py` | E11: the `profile` view with every hook, adaptive attacks and ordinary programs in training, judged once on new recordings (`docs/results/strong`) |
| `experiments/ordinary.py` | records ordinary programs process by process, for training and for the false alarms of E11 |
| `experiments/rootkit_score.py` | scores the rootkit recordings in `docs/results/kvm_curing` and `docs/results/kvm_ringreaper` with saved models |
| `experiments/soak.py` | hours of normal work under `watch`: false alarms per hour, and scripts run beside that work (root) |
| `experiments/watch_eval.py` | the live detector judged window by window: calibrated thresholds, window AUC, false alarms per hour |
| `experiments/per_process.py` | live windows scored whole and by the script's own process alone |
| `experiments/busy_host.py` | the busy-host numbers of the paper, from the logs of both two-hour runs |
| `experiments/live_tests.py` | do two views differ in live windows, on all paths and on the queued ones: bootstrap over whole scripts, Holm-adjusted over the detectors |
| `experiments/no_counts.py` | LR and RF on the object view without operation counts, in live windows |
| `experiments/cut_check.py` | how much of a script a sequence model still reads in a live window |

## Data

### Laptop (kernel 7.3, eBPF sensor): the recordings of the paper

| File | What | Rows |
|---|---|---|
| `data/laptop_train.jsonl.gz`, `laptop_test.jsonl.gz` | 1,000 + 1,000 scripts (seeds from 50001) and 500 + 500 (from 60001) | 8,000 / 4,000 |
| `data/laptop_real.jsonl.gz`, `laptop_real_mixed.jsonl.gz` | fio, qemu-img, PostgreSQL 18, alone and with a script beside them | 288 / 960 |
| `data/laptop_real2.jsonl.gz`, `laptop_real2_mixed.jsonl.gz` | TigerBeetle and Node.js, likewise | 42 / 140 |
| `data/laptop_watch_big.jsonl.gz` | live windows, 1,344 trials of two, 300 test scripts (`laptop_watch_main`: the first set, 36 scripts; `laptop_watch`: the pilot) | 2,688 |
| `data/laptop_adaptive.jsonl.gz` | adaptive attacker | 3,200 |
| `data/laptop_train_dir.jsonl.gz`, `laptop_adaptive_dir.jsonl.gz` | the same with directory classes | 8,000 / 3,200 |
| `data/laptop_train_hooks.jsonl.gz` | training scripts with the mmap and truncation hooks | 8,000 |
| `data/laptop_mmap_*.jsonl.gz`, `laptop_truncate_*.jsonl.gz` | attacks through mappings and truncation, without (`blind`) and with (`seen`) the hooks | 1,600 each |
| `data/laptop_falco.jsonl.gz`, `laptop_tetragon.jsonl.gz` | telemetry of Falco 0.45.2 and Tetragon 1.8.0 | 1,200 each |

`./laptop.sh score` recomputes the results in `docs/results/laptop/` from them, except the sequence models (Colab) and the
overhead (a measurement); it skips what exists, so remove a result first to see it made again;
[`EXPERIMENTS.md`](EXPERIMENTS.md) lists the command behind each one.

### KVM guest on the laptop (Ubuntu, kernel 7.0, eBPF sensor)

| File | What | Rows |
|---|---|---|
| `data/kvm_train.jsonl.gz`, `kvm_test.jsonl.gz` | 1,000 + 1,000 scripts (seeds from 1400001) and 500 + 500 (from 1500001) | 8,000 / 4,000 |
| `data/kvm_watch.jsonl.gz` | live windows, 300 test scripts, backgrounds none and fio (seeds from 1210001) | 2,688 |
| `data/kvm_watch_build.jsonl.gz` | live windows, 100 test scripts beside a compiler (from 1240001) | 896 |

### Emulated VM (kernel 7.0, eBPF sensor)

| File | Scripts | Episodes | Use |
|---|---|---|---|
| `data/train_big.jsonl.gz` | 2,000 benign + 2,000 attack, seeds 10001-12000 | 16,000 | training |
| `data/test_big.jsonl.gz` | 1,000 + 1,000, seeds 30001-31000 | 8,000 | testing |
| `data/pilot.jsonl.gz`, `data/test.jsonl.gz` | 400 + 400 each | 3,200 each | development, quick runs |
| `data/real.jsonl.gz` | fio, qemu-img, PostgreSQL 18, 3 seeds | 144 | real programs |
| `data/real_mixed.jsonl.gz` | the same with a benign or attack script beside each run, 4 seeds | 384 | real programs as noise |

Each script runs on every path, so every episode has lookalikes on the other paths.

### Public (downloaded at pinned versions, never redistributed)

| Role | Dataset | Year | Tool | Traces | Duplicates, benign / attack | Attacks also benign | Length-only accuracy |
|---|---|---|---|---|---|---|---|
| main | LID-DS 2021 ([Grimmer et al., CRITIS 2022](https://doi.org/10.1007/978-3-031-35190-7_6)), Leipzig University | 2021 | Sysdig | 10,816 of 17,192 recordings, 15 scenarios* | 2% / 1% | 0% | 0.69 |
| support | WordPress containers ([Frasão et al., ISCC 2024](https://doi.org/10.1109/ISCC61673.2024.10733595)) | 2024 | Sysdig | 200 | 0% / 1% | 0% | 0.86 |
| support | Linux HIDS dataset ([arXiv:2610.01250](https://arxiv.org/abs/2610.01250)) | 2026 | Sysdig | 1,618 captures, 122 M calls | 0% / 0% | 0% | 0.69 |
| classic | DongTing ([Duan et al., JSS 2023](https://doi.org/10.1016/j.jss.2023.111745)) | 2022 | strace | 14,903 | 52% / 71% | 44% | 0.87 |
| classic | ADFA-LD ([Creech and Hu, WCNC 2013](https://doi.org/10.1109/WCNC.2013.6555301); copy in DongTing) | 2013 | auditd | 5,951 | 40% / 2% | 1% | 0.73 |
| audited only | FHIDS (GitHub only, no paper found) | 2023 | eBPF | 14,154 | 83% / 77% | 39% | 0.88 |
| audited only | PLAID ([Ring et al., DTRAP 2021](https://doi.org/10.1145/3461462); copy in DongTing) | 2021 | strace | 39,323 | 86% / 82% | 51% | 0.85 |

- **Main:** LID-DS 2021, the established modern dataset: a university group, a peer-reviewed report, 15 scenarios with real exploits.
  *All attack recordings and up to 600 normal ones per scenario are kept.
- **Support:** recent, with caveats. WordPress has only 200 traces; the 2026 dataset is a preprint.
- **Classic:** old (ADFA-LD is from 2013), kept so that results can be compared with earlier work, not as evidence about today's systems.
- **Audited only:** the audit's findings about them are results, but no detector is judged on them unless you pass
  `--audit-only-too`. FHIDS has no paper that we could find, and every kept PLAID attack trace also occurs in FHIDS.

Two attack-only sources measure exposure, never detection, because they have no benign activity:

| Source | Year | Tool | Used |
|---|---|---|---|
| CasinoLimit ([Kilian et al., RAID 2025](https://doi.org/10.1109/raid67961.2025.00039)): human pentesters, 114 game instances | 2024 | auditd | 8,274 labelled actions, 4.9 M audited calls |
| Linux IoT malware | 2021-2025 | strace | 26,588 of 47,248 records |

"Attacks also benign": attack traces equal to a benign trace after collapsing repeated
calls. "Length-only accuracy": balanced accuracy from trace length and vocabulary size
alone. Cleaning drops duplicates and
contradicting traces before any detector sees them. The 2026 archive holds 1,309 benign
and 309 attack captures (its paper reports 329 attacks); labels follow its folders, and
all captures of one program or exploit stay on one side of a split.

## Results on the laptop

Tables and figures: [`docs/results/laptop/paper/`](docs/results/laptop/paper). In short, for Random Forest:

**Whole scripts, accuracy.** Trained on the syscall path only, the object view keeps its accuracy on paths it
has never seen; the unified view does not. With recordings of every path in training, the two are close.

| Trained on | View | syscall | uring | uringq | sqpoll |
|---|---|---|---|---|---|
| syscall path | `syscall` | 0.937 | 0.500 | 0.500 | 0.500 |
| syscall path | `unified` | 0.932 | 0.932 | 0.514 | 0.514 |
| syscall path | `object` | 0.913 | 0.911 | 0.910 | 0.910 |
| every path | `unified` | 0.929 | 0.929 | 0.898 | 0.890 |
| every path | `object` | 0.916 | 0.916 | 0.917 | 0.915 |

**Live 2-second windows, AUC, all paths pooled** (1,200 windows of 300 scripts). Every view of a row learned from
the same recordings.

| Trained on | Detector | `syscall` | `unified` | `object` |
|---|---|---|---|---|
| syscall path | LR | 0.681 | 0.783 | 0.857 |
| syscall path | RF | 0.657 | 0.802 | 0.853 |
| syscall path | XGBoost | 0.593 | 0.813 | 0.827 |
| every path | LR | 0.687 | 0.884 | 0.850 |
| every path | RF | 0.727 | 0.916 | 0.877 |
| every path | XGBoost | 0.755 | 0.949 | 0.825 |

The object view beats the syscall view in every row. Without io_uring recordings in training it is ahead of the unified view for
LR and RF (Holm p = 0.04) and level for XGBoost; with them, the unified view wins for RF and XGBoost
([`live_tests.json`](docs/results/laptop/live_tests.json)).

**The same windows, AUC on the worst path.** The attacker picks the path, so the pooled value can flatter a view that
fails on one of them. Column heads name the training set; the sequence models read folded repetitions.

| Detector | `unified`, syscall path | `object`, syscall path | without counts | `unified`, every path | `object`, every path | without counts |
|---|---|---|---|---|---|---|
| LR | 0.70 | 0.85 | 0.90 | 0.86 | 0.84 | 0.92 |
| RF | 0.72 | 0.84 | 0.87 | 0.90 | 0.86 | 0.87 |
| XGBoost | 0.76 | 0.81 | - | 0.92 | 0.82 | - |
| CNN | 0.76 | 0.84 | - | 0.95 | 0.83 | - |
| GRU | 0.84 | 0.86 | - | 0.90 | 0.89 | - |
| LSTM | 0.82 | 0.83 | - | 0.98 | 0.86 | - |
| Transformer | 0.51 | 0.73 | - | 0.52 | 0.77 | - |
| BERT | 0.52 | 0.77 | - | 0.55 | 0.70 | - |
| DeepLog | 0.46 | 0.71 | - | 0.54 | 0.70 | - |

Trained on the syscall path, the GRU and the LSTM have the highest pooled AUC on the unified view (0.91 each), but lose it on
queued requests. The operation counts of the object view help on whole recordings and hurt in live windows, where they
include the background. Without them LR has an AUC of 0.91 instead of 0.86 and detects 70% of the attacks at 9% false alarms
on benign scripts ([`no_counts.json`](docs/results/laptop/no_counts.json)).

These windows replace a first set of 36 scripts (0.14.2 and before; its summaries are in
[`windows_first`](docs/results/laptop/windows_first)). That set was too small to separate the object and the unified view without io_uring
recordings in training, and we wrongly read this as "no gain from grouping". The size of the new set and its seeds were fixed before it was recorded.
On the first set, without io_uring recordings in training, the object view differed from the unified view by -0.06 (LR),
0.00 (RF) and 0.06 (XGBoost) in AUC, and every 95% interval held zero.

**A second system and a background never seen.** The same frozen models, AUC on the worst path, on 300 new scripts recorded in a
KVM guest (Ubuntu, kernel 7.0), and on 100 recorded there beside a compiler in a loop. fio is in the training data, the compiler is not.

| Trained on | Detector | `unified`: laptop | KVM | compiler | `object`: laptop | KVM | compiler |
|---|---|---|---|---|---|---|---|
| syscall path | LR | 0.70 | 0.74 | 0.72 | 0.85 | 0.85 | 0.88 |
| syscall path | RF | 0.72 | 0.75 | 0.74 | 0.84 | 0.82 | 0.82 |
| syscall path | XGBoost | 0.76 | 0.74 | 0.75 | 0.81 | 0.84 | 0.83 |
| syscall path | CNN | 0.76 | 0.80 | 0.42 | 0.84 | 0.86 | 0.58 |
| syscall path | GRU | 0.84 | 0.84 | 0.48 | 0.86 | 0.86 | 0.53 |
| syscall path | LSTM | 0.82 | 0.85 | 0.43 | 0.83 | 0.84 | 0.55 |
| syscall path | Transformer | 0.51 | 0.51 | 0.44 | 0.73 | 0.73 | 0.56 |
| syscall path | BERT | 0.52 | 0.51 | 0.44 | 0.77 | 0.78 | 0.38 |
| syscall path | DeepLog | 0.46 | 0.49 | 0.38 | 0.71 | 0.73 | 0.50 |
| syscall path | LR, no counts | | | | 0.90 | 0.89 | 0.89 |
| syscall path | RF, no counts | | | | 0.87 | 0.85 | 0.86 |
| every path | LR | 0.86 | 0.90 | 0.83 | 0.84 | 0.84 | 0.88 |
| every path | RF | 0.90 | 0.91 | 0.78 | 0.86 | 0.87 | 0.86 |
| every path | XGBoost | 0.92 | 0.93 | 0.87 | 0.82 | 0.83 | 0.86 |
| every path | CNN | 0.95 | 0.96 | 0.38 | 0.83 | 0.86 | 0.61 |
| every path | GRU | 0.90 | 0.90 | 0.46 | 0.89 | 0.89 | 0.56 |
| every path | LSTM | 0.98 | 0.98 | 0.47 | 0.86 | 0.86 | 0.57 |
| every path | Transformer | 0.52 | 0.53 | 0.44 | 0.77 | 0.76 | 0.40 |
| every path | BERT | 0.55 | 0.54 | 0.43 | 0.70 | 0.72 | 0.50 |
| every path | DeepLog | 0.54 | 0.51 | 0.44 | 0.70 | 0.74 | 0.47 |
| every path | LR, no counts | | | | 0.92 | 0.90 | 0.89 |
| every path | RF, no counts | | | | 0.87 | 0.83 | 0.88 |

- Beside fio the guest repeats the laptop: the object view beats the syscall view for all nine detectors.
- Beside the compiler the unified view loses its lead, and **every sequence model fails** (at most 0.67 over all paths). It reads only both
  ends of a window, and the compiler's later processes push the script out: [`cut_check.py`](experiments/cut_check.py) finds none of its ring
  requests left in 60 of 60 windows. LR, RF and XGBoost read the whole window and keep 0.84 to 0.89 over all paths on the object view.
- Thresholds carry over less well. The LSTM on the unified view raises 5% false alarms on benign scripts on the laptop and 12% in the guest,
  where it also alarms on 17% of the windows that hold only fio.

Results: [`docs/results/kvm`](docs/results/kvm) (with the protocol fixed before the recording) and [`docs/results/kvm_build`](docs/results/kvm_build).

**Ways around the hooks.** Share of attacks caught at 5% false alarms by the RF on the object view:

| Attack | Usual form | Without the hook | With the hook | With the hook, trained on such attacks |
|---|---|---|---|---|
| overwriting through `mmap`, all families | 0.93 | 0.68 | 0.44 | 0.96 |
| wipe through `ftruncate` | 0.96 | 0.06 | 0.04 | 0.99 |

A hook alone does not help: the detector has to have seen such attacks. No benign script here maps files, so
the last number for `mmap` says that mappings are visible, not that they are told apart from benign ones.

The unified view sees both calls without a new hook, but the RF trained on every path does not use them until it has seen such
attacks: 0.70 for `mmap` and 0.11 for `ftruncate` as trained, 1.00 for both after retraining (`mmap_unified`, `truncate_unified`).

**Mimicry.** AUC of the RF, trained and tested on every path (`adaptive_dir`); the second number after retraining on such attacks:

| Attack | `unified` | `object` | `objdir` |
|---|---|---|---|
| as in training | 0.96 / 0.95 | 0.97 / 0.97 | 0.98 / 0.98 |
| slow | 0.90 / 0.90 | 0.87 / 0.89 | 0.93 / 0.94 |
| mimic | 0.56 / 0.61 | 0.60 / 0.69 | 0.71 / 0.82 |
| both | 0.53 / 0.60 | 0.54 / 0.62 | 0.64 / 0.75 |

Copying benign behaviour defeats the unified view as well. The object view is not significantly better than it at any level;
the directory classes are, at `mimic` before and after retraining (Holm p = 0.016).

**Cost.** Loss of fio throughput, median of 15 rounds:

| | loaded, fio not recorded | fio recorded |
|---|---|---|
| cached reads, psync / io_uring | 23% / 17% | 52% / 54% |
| O_DIRECT reads, psync / io_uring | 0.5% / 1.2% | 2.8% / 2.4% |

The first column is paid by every process on the machine while the sensor is loaded.

### Sequence models

Mean accuracy over five seeds on whole scripts ([`deep_models.json`](docs/results/laptop/deep_models.json), all detectors in
[`accuracy.tex`](docs/results/laptop/paper/accuracy.tex)). Trained on the syscall path only:

| | `syscall` view: syscall / uringq | `unified`: syscall / uringq | `object`: syscall / uringq |
|---|---|---|---|
| CNN | 0.944 / 0.506 | 0.945 / 0.507 | 0.934 / 0.931 |
| GRU | 0.954 / 0.511 | 0.949 / 0.519 | 0.932 / 0.924 |
| LSTM | 0.951 / 0.500 | 0.945 / 0.563 | 0.918 / 0.917 |
| Transformer | 0.831 / 0.500 | 0.777 / 0.759 | 0.869 / 0.868 |
| BERT | 0.833 / 0.500 | 0.784 / 0.773 | 0.868 / 0.866 |
| DeepLog | 0.817 / 0.500 | 0.808 / 0.500 | 0.743 / 0.743 |

A larger model does not help: on the syscall view every one of them ends at chance. The object view keeps what it has.
**With every path in training, GRU and LSTM on the unified view are the best detectors here** (0.950 and 0.952 on
`uringq`, against 0.938 and 0.936 on the object view).

**In live windows these models need folded repetitions.** Cut at 1,024 tokens, no sequence model exceeds an AUC of 0.64 on the object
view. The cause is the input length, not the view: a window beside fio holds about 23,000 tokens in the object view, and what is left after
the cut is mostly fio's own file. `train --fold` folds repetitions before the cut. AUC over all paths, with folding:

| | syscall path only: `syscall` / `unified` / `object` | every path: `syscall` / `unified` / `object` |
|---|---|---|
| CNN | 0.726 / 0.861 / 0.848 | 0.736 / 0.970 / 0.852 |
| GRU | 0.659 / 0.910 / 0.866 | 0.627 / 0.910 / 0.899 |
| LSTM | 0.682 / 0.909 / 0.844 | 0.680 / **0.989** / 0.868 |
| Transformer | 0.526 / 0.534 / 0.752 | 0.540 / 0.534 / 0.794 |
| BERT | 0.517 / 0.547 / 0.795 | 0.531 / 0.566 / 0.730 |
| DeepLog | 0.482 / 0.503 / 0.734 | 0.487 / 0.541 / 0.722 |

The LSTM on the unified view, trained on every path, is the best live detector here: at the threshold for 5% false alarms it catches 94% of the
attack windows and flags 5% of the benign script windows.

### Hooks or grouping?

[`docs/results/laptop/ablation.json`](docs/results/laptop/ablation.json), from `experiments/ablation.py`. The object view changes two
things at once: its events come from LSM hooks, and they are grouped by kernel object. Trained on the syscall path only:

| Input | RF: syscall / uringq | RF: live-window AUC | LR: syscall / uringq | LR: live-window AUC |
|---|---|---|---|---|
| unified view | 0.932 / 0.514 | 0.80 | 0.930 / 0.514 | 0.78 |
| unified, 1-grams (no order) | 0.768 / 0.768 | 0.56 | 0.715 / 0.715 | 0.60 |
| LSM hooks in time order | 0.894 / 0.780 | 0.84 | 0.902 / 0.781 | 0.82 |
| LSM hooks, 1-grams | 0.701 / 0.701 | 0.63 | 0.643 / 0.643 | 0.65 |
| LSM hooks per object | 0.889 / 0.888 | 0.88 | 0.872 / 0.864 | 0.91 |
| object view (adds failed opens and counts) | 0.913 / 0.910 | 0.85 | 0.915 / 0.918 | 0.86 |

- **On whole scripts each step helps.** Hooks alone bring back about two thirds of what queued requests cost; grouping them by object brings
  back the rest. The recordings hold no object identity for calls and ring requests, so grouping without
  the hooks is untested. With one request in flight, grouping changes nothing (RF) or costs a little (LR). The VM shows the same steps.
- **Throwing the order away is no substitute**: 1-grams give the same accuracy on every path, but a low one.
- **In live windows grouping helps too**, when training holds no io_uring: +0.08 for LR (Holm p < 0.001) and +0.04 for RF (Holm p = 0.04) over
  the same hooks in time order. With every path in training the difference is not significant.
- **The counts hurt in live windows**, where they include the background program: without them LR rises from 0.86 to 0.91. For live use
  with LR, hooks per object without the counts are the better input.

### Another machine, and attacks never seen

[`docs/results/cross_machine.json`](docs/results/cross_machine.json), from `experiments/cross_machine.py`. The laptop (bare
metal, kernel 7.3) and the VM (Ubuntu, kernel 7.0) recorded different scripts of the same generator.

**The result does not depend on the machine.** Random Forest, trained on the syscall path of one, accuracy on the other:

| Trained on, tested on | View | syscall | uring | uringq | sqpoll |
|---|---|---|---|---|---|
| laptop, VM | `syscall` | 0.940 | 0.500 | 0.500 | 0.500 |
| VM, laptop | `syscall` | 0.938 | 0.500 | 0.500 | 0.500 |
| laptop, VM | `unified` | 0.941 | 0.941 | 0.513 | 0.513 |
| VM, laptop | `unified` | 0.940 | 0.940 | 0.505 | 0.509 |
| laptop, VM | `object` | 0.904 | 0.904 | 0.901 | 0.902 |
| VM, laptop | `object` | 0.911 | 0.909 | 0.910 | 0.907 |

**It does depend on having seen the kind of attack.** With one attack family left out of training, the same detectors
catch this share of its scripts on the other machine's syscall path (at 0-8% false alarms):

| View | sweep | rewrite | wipe | beacon | exfil |
|---|---|---|---|---|---|
| `syscall` | 0.06 | 0.19 | 0.37 | 0.01 | 0.00 |
| `unified` | 0.07 | 0.27 | 0.30 | 0.01 | 0.00 |
| `object` | 0.98 | 0.40 | 0.38 | 0.05 | 0.02 |

The object view gives the same numbers on every path, and is far better on sweeps, but **no view recognises an unknown
exfiltration or beacon**. High recall of the other two views on `uringq` and `sqpoll` in the result file is not
detection: they flag most benign scripts there as well.

## Reference results from the VM

These come from recordings made in an emulated VM: a second kernel and machine, and a reference for your own
runs (see [`EXPERIMENTS.md`](EXPERIMENTS.md)).

### 1. Detectors go blind when the I/O path changes

Trained on the syscall path only (16,000 episodes, 10.2 M events), tested on 8,000 episodes
of unseen scripts on all four paths (5.1 M events). Cells are accuracy; chance is 0.5.

| Detector | View | syscall | uring | uringq | sqpoll |
|---|---|---|---|---|---|
| Logistic Regression | `syscall`: classic trace | 0.942 | 0.529 | 0.529 | 0.529 |
| Logistic Regression | `unified`: both streams, shared names | 0.942 | 0.942 | 0.511 | 0.510 |
| Logistic Regression | `object`: per kernel object | 0.921 | 0.922 | 0.920 | 0.921 |
| Random Forest | `syscall` | 0.944 | 0.500 | 0.500 | 0.500 |
| Random Forest | `unified` | 0.943 | 0.943 | 0.505 | 0.505 |
| Random Forest | `object` | 0.912 | 0.911 | 0.914 | 0.912 |

On `io_uring` paths, Random Forest misses every attack while Logistic Regression flags 84%
of benign scripts. Merging both streams works while one request is in flight; with eight,
requests interleave and almost every benign script is flagged. The object view holds on
every path, at 2-3 points below the classic view on plain system calls (exact McNemar,
Holm-adjusted within each training regime, in `summary.json`). Over ten refits on resampled training sets the standard deviation is at most
0.007. Attack families left out of training are mostly missed (recall 0.00-1.00).

**With recordings of every path in training, the unified view does as well.** The same test
episodes, the same detectors, training scripts on all four paths:

| Detector | View | syscall | uring | uringq | sqpoll |
|---|---|---|---|---|---|
| Logistic Regression | `syscall` | 0.932 | 0.563 | 0.562 | 0.554 |
| Logistic Regression | `unified` | 0.939 | 0.938 | 0.914 | 0.916 |
| Logistic Regression | `object` | 0.924 | 0.926 | 0.923 | 0.924 |
| Random Forest | `syscall` | 0.946 | 0.526 | 0.524 | 0.550 |
| Random Forest | `unified` | 0.939 | 0.937 | 0.906 | 0.909 |
| Random Forest | `object` | 0.914 | 0.912 | 0.919 | 0.915 |

So the object view is not more accurate than a detector that has seen `io_uring`. What it
buys is that it needs no `io_uring` recordings in training. With them, Logistic Regression shows no
significant difference between the two views on any path, and Random Forest is slightly better in the
unified view on `syscall` and `uring` (exact McNemar, Holm-adjusted). The syscall view stays near chance
either way: the evidence is not in it.

![Accuracy by I/O path, trained on every path](docs/results/paired/accuracy_by_path_all.png)

PCA shows why. In the first ten components of the `syscall` view, changing only the I/O
path moves a script further than the distance between two unrelated episodes (lookalike
shift 1.31); in the `unified` view the shift is 0.02 with one request in flight and 0.72
with eight; in the `object` view it is 0.00. Factor analysis of operation counts finds a
network factor (recv, connect, socket, sleep) whose score is higher for attacks on every
path. `python -m deadringer explore` draws both
([`docs/results/explore/pca.png`](docs/results/explore/pca.png)).

### 2. Public datasets: the label shows without I/O, and io_uring programs look like attacks

- Deleting every call that has an `io_uring` operation from training and test changes
  LR and RF balanced accuracy by at most 0.05 on every dataset judged so far: these labels are
  carried by other calls, so these datasets cannot show an `io_uring` evasion by
  themselves.
- **On LID-DS 2021, the main dataset, detectors lose much of what they caught** when the I/O of each recording is
  moved to `io_uring`: of the attacks that Random Forest detected, 62% go unnoticed, for LR 44%. XGBoost falls from 81%
  to 25% of all attacks. SQPOLL gives 62%, 53% and 22%. Read this with three limits: the detectors are modest to begin
  with (balanced accuracy 0.81-0.84, 11-13% false alarms); LR also raises its false alarms from 11% to 28%; and
  retraining brings it back (next point), so the move makes traces unfamiliar rather than removing the evidence. This is a simulated move; LID-DS holds no `io_uring`
  recordings. It also moves the I/O of the whole recorded program, which here is the victim's service: read it as a
  monitored service that migrates to `io_uring`, not as an attacker who evades. (Of 1,390 attacks that Random Forest had
  detected it loses 860, 62%, and gains 56 others, so its recall falls from 78% to 33%.)
- **Retraining repairs most of it** ([`public_retrain.json`](docs/results/public_retrain.json), `public_data.py retrain`). Trained and
  tested on moved traces, Random Forest detects 77% of the LID-DS attacks (78% before the move, 33% without retraining) and LR 71%
  (73%, 54%), at 15% and 13% false alarms (13% and 11% before). Under SQPOLL it is 76% and 71%. Training on original and
  moved traces together serves both: 78% and 77% for Random Forest. LR is back at 92% on the 2026 dataset, Random Forest at 92% on ADFA-LD, and
  the false alarms on WordPress fall from at least 96% to at most 10%. The retraining data are rewritten traces too.
- The sequence models lose accuracy there too, balanced from 0.74-0.79 to 0.63-0.68: they catch fewer attacks (73-76%
  before, 58-70% after), and CNN, GRU and LSTM also flag about twice as many benign recordings (GRU 21% to 39%).
  DeepLog is weak before the move (0.63) and flags nearly everything after it.
- Left out of training, a LID-DS scenario is hardly recognised: LR catches 47% of its attacks at 35% false alarms,
  Random Forest 30% at 19% (mean over scenarios, unmoved traces). The same limit as for unseen attack families above.
- On the 2026 dataset, moving the I/O of each capture to `io_uring` lets 62% of the
  attacks that LR detected go unnoticed (remote code execution: 100% detected before,
  3% after; malware: 100% and 18%). Random Forest holds. Under SQPOLL
  the same detector loses 11%, and on the three older or smaller datasets LR loses
  at most 3%. Share of detected attacks that go unnoticed after the move:

  | Dataset | LR, `io_uring` | LR, SQPOLL | RF, `io_uring` | RF, SQPOLL |
  |---|---|---|---|---|
  | LID-DS 2021 | 44% | 53% | 62% | 62% |
  | Linux HIDS 2026 | 62% | 11% | 3% | 9% |
  | ADFA-LD | 1% | 3% | 22% | 17% |
  | DongTing | 0% | 0% | 1% | 2% |
  | WordPress | 0% | 0% | 0% | 0% |

  On WordPress nothing escapes because nearly every benign trace is flagged as well (95-100%).
- Most sequence models lose attacks on the 2026 dataset too. Share of all attacks caught before / after / after with
  SQPOLL: GRU 0.91 / 0.18 / 0.88, LSTM 0.92 / 0.19 / 0.92, BERT 0.87 / 0.35 / 0.91, Transformer 0.87 / 0.31 / 0.94,
  SVM 0.86 / 0.25 / 0.72, CNN 0.95 / 0.77 / 0.93, XGBoost 0.91 / 0.89 / 0.78.
- FHIDS and PLAID are audited only (see [Data](#data)): every kept attack trace of PLAID also occurs in
  FHIDS, as do 36% of its benign traces. PLAID and ADFA-LD come from the copies in DongTing's archive.
- The rewrite is close to real recordings for our own scripts on `uring` (n-gram overlap 0.98)
  and less so on `sqpoll` (0.67) and for fio (0.73 and 0.79).
- The 2026 dataset's own `run_io_uring` scenario, a benign program, is flagged in every
  capture by both detectors, and its Sysdig capture is 81% `io_uring_enter`: the I/O is
  not in the data.
- Its look-alike benign scenarios (sudoedit, SQL use, login, semtimedop) are flagged at
  67-100% while desktop scenarios are at 0%: the detectors separate the environment of
  the captures, not the behaviour.
- Trained on one dataset and tested on another, balanced accuracy is 0.38-0.60 and
  mostly 0.5: chance (five judged datasets, LR and RF).

### 3. Rules on LSM hooks

Rate rules on LSM hooks seem to catch more attacks once they move to `io_uring`. They do not: a
connect through `io_uring` calls `socket_connect` twice, so every script looks busier, benign ones
included. Counted once per socket, the rules give the same result on every path
([`docs/results/rules.json`](docs/results/rules.json); detection / false-positive rate):

| Rules | syscall | uring, uringq, sqpoll |
|---|---|---|
| on system calls | 0.29 / 0.07 | 0.00 / 0.00 |
| on LSM hooks | 0.14 / 0.06 | 0.33 / 0.20 |
| on LSM hooks, repeated connects counted once | 0.14 / 0.06 | 0.14 / 0.06 |

### 4. Real programs, real malware and human attackers

One program, its I/O backend switched by a setting (3 seeds):

| Program | I/O hidden from a syscall monitor | Unseen windows for STIDE, classic view | Same, object view |
|---|---|---|---|
| fio, 7 jobs, 8 in flight | 20% | 0.8% before, 15.7% after | 0.0% before, 0.1% after |
| PostgreSQL 18, `io_method`, 4 workloads | 26% | 0.5% before, 24.0% after | 0.3% before, 0.3% after |
| qemu-img bench, 4 jobs, 8 in flight | 53% | 5.8% before, 56.9% after | 0.2% before, 6.5% after |

STIDE learns each program on system calls from the other seeds; "unseen windows" is the
share of call windows it never saw.

With a benign or attack script running beside each program run (4 seeds; trained on the
syscall path of the synthetic scripts and seeds 101-102, tested on seeds 103-104), Random
Forest in the classic view scores 0.77 on system calls and 0.50 on every `io_uring` path;
in the object view 0.82, 0.75, 0.77 and 0.79. Each cell has only 28-60 test episodes,
so read this as a check that the pipeline works on real programs, not as a result. Trained on
every path, Random Forest scores 0.80, 0.93, 0.87 and 0.79 in the unified view and 0.78, 0.82,
0.83 and 0.75 in the object view.

In 11,031 distinct behaviours of Linux malware (26,588 records, VirusShare uploads
2021-2025, seven architectures), a median of 70% of system calls have an `io_uring`
operation (mirai 80%, gafgyt 71%). This is an upper bound from call types, not a
working evasion.

CasinoLimit shows the same for people: 114 instances of a pentest challenge, whose labels point at single
auditd events ([`docs/results/casinolimit_exposure.json`](docs/results/casinolimit_exposure.json); median over
instances [quartiles]):

| Upper bound, from call types | with `socket` | without `socket` |
|---|---|---|
| audited calls that have an `io_uring` operation | 90% [76%, 98%] | 42% [17%, 76%] |
| actions with no audited system call left | 23% [14%, 32%] | 16% [8%, 25%] |

Over half of the calls create sockets, mostly in port scans (nmap), and `io_uring` creates sockets only since Linux 5.19: three of
the four machines ran 6.1, one 5.15. **Most actions stay visible**: 73% [66%, 82%] have an audited `execve`, which has
no `io_uring` operation. The shares hold for the audit rules of that game; with a rule on every `execve`, fewer
actions would disappear, and auditd can also be given rules for `io_uring` operations (Linux 5.16).

## How it works

| Part | File |
|---|---|
| Workload: 10 benign and 5 simulated attack behaviours | `src/workload.c` |
| eBPF sensor and loader | `src/bpf/sensor.bpf.c`, `src/sensor.c` |
| Event vocabulary and views | `deadringer/ops.py` |
| Detectors; sequence models | `deadringer/detectors.py`; `deadringer/deep.py` |
| Evaluation and statistics | `deadringer/evaluate.py` |
| Saved models, live monitoring | `deadringer/model.py`, `deadringer/live.py` |

Views: `syscall` is a classic trace; `concat` adds `io_uring` requests as they are;
`unified` maps both to shared operation names; `object` groups LSM events by the file or
socket they touched, adds failed opens and order-free operation counts. Concurrent
requests interleave across objects, but the steps applied to one file keep their order.

An episode chains 3 to 6 behaviours; in an attack episode one or two are replaced by a
simulated attack. Benign and attack scripts both use `io_uring`, so "uses io_uring" says
nothing about the label.

## Safety

The attack behaviours simulate I/O patterns; there is no malware here. The generator
works in its own temporary folder with fixed relative names, writes filler bytes, and
sends data only to a listener on 127.0.0.1. The malware dataset holds traces, not
binaries. The LSM programs only observe and never change a verdict. Model files are
pickles: load only your own.

## Limitations

- **The labelled recordings are synthetic.** Training and test scripts have different
  seeds but come from one generator, and the attack evidence sits in the I/O by design.
- **Unseen attacks are mostly missed** when a whole attack family is left out of training.
- **Isolation Forest is near chance**, and STIDE loses accuracy on concurrent paths.
- **Training on every path is a strong alternative** when such recordings exist: the unified
  view then matches the object view (section 1).
- **Mapped files are invisible by default.** Reads and writes through `mmap` never reach the
  `file_permission` hook. `collect --mmap` adds the hook on `mmap_file`, and `adaptive.py
  --levels none mmap` the attack that needs it. The same holds for truncation: `--truncate` adds
  `file_truncate` and `path_truncate` (Linux 6.2 or later), and `--levels none truncate` the wipe that needs
  them (6.9 or later on the `io_uring` paths). See the results on the laptop for what each
  of the two costs a detector.
- **Two mimicking attacks are the benign behaviour.** At level `mimic`, the exfiltration runs the
  code of the sync and the beacon that of the fetch, so no behavioural detector can separate
  those segments. Read the AUC per family, which `adaptive.py score` prints, not only the pooled one.
- No real `io_uring` malware has been recorded.
- **Before 0.17.0 a long `watch` went blind.** The sensor kept at most 1,024 processes and never forgot finished ones, so
  after about 1,000 child processes it missed every new one without a warning. The recordings in this repository are
  not affected: each has its own session, and none holds more than 156 processes. The sensor now drops finished
  processes, and stops with an error if it ever cannot follow a new one.
- **`--per-process` has blind spots of its own.** A program that scores high in normal work gets a higher threshold, so
  an attack inside that program (a script run by the system's Python, for one) is harder to see. An attack spread over
  several processes is seen in parts. A program that calibration never ran gets the default threshold and may well alarm:
  beside two hours of busy work, 12 of 40 runs of benign scripts did (`docs/results/kvm/soak3`).
- The rewrite of public traces is checked against real recordings but is still a model
  of what a monitor would see.
- **The sensor is expensive on cached I/O**, also for processes that it does not record.
- **Attacks of a kind that training never held are mostly missed**, in every view; see "Another machine, and attacks
  never seen". The detectors recognise known behaviour on a new I/O path, not new behaviour.
- x86-64 only, and two machines: one laptop and an emulated VM, with the same script generator. Falco and Tetragon
  were tried on the laptop only. Falco ran without its optional `krsi` plugin, which can report operations made through
  `io_uring`; that combination is untested here.

## Data sources

Linux HIDS dataset 2026 ([repository](https://github.com/TYLkhjy/A-Linux-HIDS-dataset)),
FHIDS ([repository](https://github.com/yaozhiweics/syscall-dataset-1)), WordPress
containers ([repository](https://github.com/Carmofrasao/hids-docker)), DongTing with its
copies of PLAID and ADFA-LD ([Zenodo 6627050](https://doi.org/10.5281/zenodo.6627050)), LID-DS 2021
([repository with the download](https://github.com/LID-DS/LID-DS)), CasinoLimit
([Zenodo 17256954](https://doi.org/10.5281/zenodo.17256954), CC BY 4.0), and
Linux-based IoT malware ([Zenodo 25375611](https://zenodo.org/records/25375611)).

## Related work

- Wagner and Soto, [Mimicry attacks on host-based intrusion detection
  systems](https://doi.org/10.1145/586110.586145), CCS 2002.
- Pasquier et al., [Practical whole-system provenance capture](https://arxiv.org/abs/1711.05296)
  (CamFlow), 2017; Han et al., [UNICORN](https://arxiv.org/abs/2001.01525), 2020.
- ARMO, [io_uring rootkit bypasses Linux security
  tools](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/), 2025.
- MatheuZ, [RingReaper](https://github.com/MatheuZSecurity/RingReaper), 2025: a C post-exploitation
  agent that does its I/O through io_uring; results in `docs/results/kvm_ringreaper`.
- Sysdig, [Detecting and mitigating io_uring abuse for malware
  evasion](https://webflow.sysdig.com/blog/detecting-and-mitigating-io-uring-abuse-for-malware-evasion), 2025.

## License

[Apache License 2.0](LICENSE), Copyright 2026 1337strike, except `src/bpf/sensor.bpf.c`, which is under
[GPL-2.0](LICENSES/GPL-2.0.txt) because the kernel requires it; `src/event.h` may be used under either.
Versions up to 0.14.1 were released under MIT. The code was written with the help of Claude (Anthropic).
