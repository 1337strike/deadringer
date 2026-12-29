# Experiments

What to run, where, and what each run answers. Every command is run from the repository
folder. Commands marked **root** need `sudo`.

| Where | What it is for |
|---|---|
| Your laptop (Arch, kernel 7.3) | anything that records kernel events, the overhead benchmark, deployment |
| Google Colab | public datasets, all detectors at full size, GRU and Transformer, the models for deployment |

The recordings shipped in `data/` were made on kernel 7.0 in an emulated VM. Recordings
from your laptop are a second kernel and a second machine; keep them apart (use your own
seeds and file names).

## Everything at once

```bash
./laptop.sh          # records what is missing (sudo), trains, scores, builds the tables
./laptop.sh score    # the same without recording
```

Steps whose output exists are skipped, so existing `data/laptop_*.jsonl.gz` are used as they are and an
interrupted run continues. Results go to `docs/results/laptop/`, tables and figures to
`docs/results/laptop/paper/`. Not covered: the real programs and the products (E2, E2b, E7b: they need the
programs installed), the sequence models (E5, Colab: put `deep_models.json` into `docs/results/laptop/`) and
E9. The sections below say what each step does.

Do not switch branches while it runs: it stops when the code changes under it.

After the results are in, tag the commit that the paper cites as `v0.14.1`. The tags `v0.9.0` and `v0.10.0`
do not contain `laptop.sh`, `paper.py` or the results.

## Which command gives which result of the paper

| In the paper | Command | Written to |
|---|---|---|
| Fig. 2 (LR, RF), refits, McNemar, unseen families | E1 `deadringer evaluate` | `results/laptop/` |
| Fig. 2 (other detectors) | E5 `deep_models.py` | `results/deep_models.json` |
| Real programs | E2, E2b `real_programs.py` | `results/laptop_real*.json`, `results/real2_*.json` |
| Table III, live windows | E6b `watch_eval.py`, models of E6; tests: `live_tests.py`; rows without counts: `no_counts.py`; the cut: `cut_check.py` | `results/watch_eval*/`, `live_tests.json`, `no_counts.json`; the same in `docs/results/kvm`, `kvm_build` |
| Table I and the public datasets | E4 `public_data.py` (`retrain` for the third value) | `docs/results/` |
| Table II, ablation: hooks, grouping, order | E1c `ablation.py` | `docs/results/laptop/ablation.json` |
| Other machine; unseen attack family | E1b `cross_machine.py` | `docs/results/cross_machine.json` |
| Exposure: malware, human pentesters | E4 `malware_exposure.py`, `casinolimit.py` | `docs/results/*_exposure.json` |
| Rules and products | E7 `rules.py`, E7b `products.py` | `results/rules.json`, `results/products.json` |
| Table IV, adaptive attacker | E8, E8b, E8c `adaptive.py` | `results/adaptive*/` |
| All tables and figures | `experiments/paper.py` | `docs/results/laptop/paper/` |
| Overhead | E3 `deadringer bench`, `overhead.py` | `results/overhead*.json` |

To let others recompute the paper, commit `data/laptop_*.jsonl.gz` and copy `results/` to
`docs/results/laptop/` (`results/` itself is ignored by git).

**Training regimes.** `evaluate`, `real_programs.py evaluate`, `products.py score` and `deep_models.py
--regimes syscall all` report each detector twice: trained on the syscall path only, and trained on
every path. Report both. The first asks whether a detector survives a path it has not seen, the second
whether the object view is still needed once `io_uring` recordings exist.

## 0. Check the laptop

```bash
sudo pacman -S --needed base-devel clang libbpf bpf python-scikit-learn python-scipy \
    python-matplotlib python-pytest python-joblib fio qemu-img postgresql
make && make sensor
python -m deadringer check
make test
sudo python -m deadringer demo
```

`demo` must end with a table. If `make sensor` or `demo` fails, send the full output.

## E1. Paired recordings on your kernel

The same seeded script on four I/O paths. Use seeds that are not in `data/`
(those use 1-400, 5001-5400, 10001-12000 and 30001-31000; real programs 1-3 and 101-104).

```bash
sudo python -m deadringer collect -n 1000 --first-seed 50001 -o data/laptop_train.jsonl.gz   # root
sudo python -m deadringer collect -n 500  --first-seed 60001 -o data/laptop_test.jsonl.gz    # root
python -m deadringer evaluate data/laptop_train.jsonl.gz --test data/laptop_test.jsonl.gz -o results/laptop
python -m deadringer explore data/laptop_test.jsonl.gz -o results/laptop_explore     # PCA, factor analysis
```

About 15 minutes of recording. Cross-machine check: train on the VM data, test on yours.

```bash
python -m deadringer evaluate data/train_big.jsonl.gz --test data/laptop_test.jsonl.gz -o results/vm_to_laptop
```

Answers: how much accuracy a syscall detector loses on each io_uring path, whether the
unified and object views fix it, and whether this holds on a second kernel. `explore`
shows the same thing without any detector: PCA of each view, and how far a script moves
when only its I/O path changes (lookalike shift).

### E1b. Another machine, and an unseen attack (no root, ~6 minutes)

```bash
python experiments/cross_machine.py
```

Trains on the laptop's recordings and tests on the VM's, and the other way round; then again with each attack family
left out of training. `--laptop TRAIN TEST` and `--vm TRAIN TEST` take recordings of any two machines.

### E1c. Hooks or grouping? (no root, ~7 minutes)

```bash
python experiments/ablation.py
```

Takes the object view apart on the recordings of E1 and the windows of E6b: LSM hooks in time order, the same grouped by
object, the full view, and versions without any order (1-grams), next to the unified view.

## E2. Real programs

fio, qemu-img and PostgreSQL 18 switch between system calls and io_uring through a
setting. PostgreSQL must be built with liburing: `pg_config --configure | grep liburing`.

```bash
sudo python experiments/real_programs.py record --seeds 6 --pg /usr -o data/laptop_real.jsonl.gz          # root
sudo python experiments/real_programs.py record --seeds 10 --pg /usr --with-workload \
     --first-seed 101 -o data/laptop_real_mixed.jsonl.gz                                                 # root
python experiments/real_programs.py analyse data/laptop_real.jsonl.gz -o results/laptop_real.json
python experiments/real_programs.py evaluate data/laptop_real_mixed.jsonl.gz --train data/laptop_train.jsonl.gz \
     -o results/laptop_real_mixed.json
```

`analyse` shows how much of each program's I/O a syscall monitor misses and how foreign
it looks after the switch. `evaluate` trains on the syscall path (synthetic scripts plus
the first half of the mixed seeds) and tests the second half on every path: the program
is background noise, a benign or attack script beside it decides the label.

### E2b. Two more real programs

TigerBeetle (a financial database built on io_uring for disk and network, driven by a
Node.js application through its official client) and Node.js itself (files on libuv's
thread pool, sockets on epoll; libuv still sets up io_uring rings when it starts).
TigerBeetle has no system-call backend and Node.js no io_uring one, so each is recorded on
its own path only: they test detectors on programs never seen in training.

```bash
mkdir -p ~/tools/tb && cd ~/tools/tb
curl -Lo tigerbeetle.zip https://linux.tigerbeetle.com && unzip -o tigerbeetle.zip
npm install tigerbeetle-node@$(./tigerbeetle version | grep -oP '\d+\.\d+\.\d+' | head -1)
cd ~/deadringer
sudo .venv/bin/python experiments/real_programs.py probe --programs tigerbeetle node --tigerbeetle ~/tools/tb/tigerbeetle
sudo .venv/bin/python experiments/real_programs.py record --programs tigerbeetle node --tigerbeetle ~/tools/tb/tigerbeetle \
     --seeds 6 -o data/laptop_real2.jsonl.gz
sudo .venv/bin/python experiments/real_programs.py record --programs tigerbeetle node --tigerbeetle ~/tools/tb/tigerbeetle \
     --seeds 10 --first-seed 101 --with-workload -o data/laptop_real2_mixed.jsonl.gz
python experiments/real_programs.py analyse data/laptop_real2.jsonl.gz --out results/real2_programs.json
python experiments/real_programs.py evaluate data/laptop_real2_mixed.jsonl.gz --train data/laptop_train.jsonl.gz \
     --out results/real2_mixed_eval.json
python experiments/rules.py --train data/laptop_train.jsonl.gz --test data/laptop_test.jsonl.gz \
     --programs data/laptop_real2.jsonl.gz -o results/rules_real2.json
```

### Public data: LID-DS 2021

LID-DS 2021 (Leipzig University; Grimmer et al., "Dataset report: LID-DS 2021", CRITIS
2022, LNCS 13723, doi 10.1007/978-3-031-35190-7_6) is the best-known modern system-call
dataset for Linux: 15 container scenarios of real vulnerable services and real exploits.
The authors moved it to a public Proton Drive folder in May 2025 (15 archives, 87 GB; the link is in the
README of [LID-DS/LID-DS](https://github.com/LID-DS/LID-DS)). Both Colab notebooks download it from there through a
browser without a window and convert it scenario by scenario; all attack recordings and up to 600 normal ones per
scenario are kept. By hand:

```bash
pip install playwright && playwright install --with-deps chromium
python experiments/lidds.py list
python experiments/lidds.py convert -o ~/deadringer-data/lidds2021.jsonl.gz
python experiments/lidds.py convert --from ~/Downloads/lidds     # archives that you downloaded yourself
```

A recording that cannot be read is skipped, as in the authors' own loader, and listed in `lidds2021_report.json`; in the
run of 27 December there was none. `run_all.py` looks for archives downloaded by hand in `STORE/lidds_raw`. A converted file made elsewhere can simply be put at
`STORE/data/lidds2021.jsonl.gz`.

The audit, the io_uring rewrite and the deep models then include it as `LIDDS21`, the main public dataset.

## E3. Sensor overhead (laptop only)

Timing from the VM means nothing. On the laptop, plugged in, other programs closed:

```bash
sudo cpupower frequency-set -g performance      # optional, makes runs comparable
sudo python -m deadringer bench --repeats 15 -o results/overhead.json                     # root
```

Throughput of a real program, 15 rounds with bootstrap intervals (about 20 minutes; `--dir` must be on
a real disk for O_DIRECT):

```bash
sudo python experiments/overhead.py --dir ~ -o results/overhead_fio.json                  # root
```

`bench` reports nanoseconds per cached 4 KiB read with the sensor off, loaded but idle, and
recording the process, for each I/O path, with bootstrap intervals.

## E4. Public datasets (Colab)

**In one go:** upload `notebooks/deadringer_run_all.ipynb` to Colab, choose an A100, Run all. It covers E4, E5 and the
sequence models of E6b, resumes after a disconnect, and leaves `deadringer-results.zip` on Drive. Locally:
`python experiments/run_all.py --store DIR --hours 10`. From the zip, `public_*.json`, `*_scenarios.json` and
`casinolimit_exposure.json` go to `docs/results/`; `deep_models.json` and `watch_eval_deep_*` to `docs/results/laptop/`.

**Section by section:**

Open `notebooks/deadringer_colab.ipynb` and run sections 1-9; every dataset is switched on.
On a laptop instead:

```bash
python experiments/public_data.py fetch --big --lidds      # 4.4 GB for the 2026 dataset; LID-DS 2021 scenario by scenario
python experiments/public_data.py audit
python experiments/public_data.py validate --pairs data/laptop_test.jsonl.gz --real data/laptop_real.jsonl.gz
python experiments/public_data.py evaluate
python experiments/public_data.py scenarios
```

| Role | Dataset | Year | Recorded with | Traces |
|---|---|---|---|---|
| main | LID-DS 2021 (CRITIS 2022) | 2021 | Sysdig | see the audit |
| support | WordPress containers (ISCC 2024) | 2024 | Sysdig | 200 |
| support | Linux HIDS dataset (arXiv:2610.01250) | 2026 | Sysdig | 1,618 captures, 122 M calls |
| classic | DongTing | 2022 | strace | 14,903 |
| classic | ADFA-LD (copy in DongTing) | 2013 | auditd | 5,951 |
| audited only | FHIDS (no paper found) | 2023 | eBPF | 14,154 |
| audited only | PLAID (copy in DongTing) | 2021 | strace | 39,323 |

`ROLE` in `experiments/public_data.py` sets this. `evaluate`, `report` and `deep_models.py` leave out the datasets that
are audited only; `--audit-only-too` brings them back. Leaving them out does not change the numbers of the others.
`public_data.py scenarios` gives alarm rates per scenario, and for LID-DS 2021 also with the scenario left out of training.

`public_data.py retrain` asks whether training on moved traces brings the detection back: same sample, folds and detectors
as `evaluate`, trained on the original traces, on the moved ones, or on both. It needs no GPU;
[`notebooks/deadringer_retrain.ipynb`](notebooks/deadringer_retrain.ipynb) runs it in Colab with the converted datasets that
the big notebook left on Drive. The result is [`docs/results/public_retrain.json`](docs/results/public_retrain.json).

### Attack-only data: exposure, not detection

```bash
python experiments/casinolimit.py fetch         # CasinoLimit, 1.7 GB from Zenodo, checksums verified
python experiments/casinolimit.py analyse
python experiments/malware_exposure.py fetch --minutes 120     # Linux IoT malware, streams 23 GB
python experiments/malware_exposure.py analyse
```

Neither source has benign activity: never train or test a detector on them.

The audit reports duplicates, attack traces that also occur as benign, overlap between
datasets, and how well trace length alone predicts the label. `evaluate` moves each
trace's I/O to io_uring with a rewrite that `validate` checks against real recordings (without
`--pairs` and `--real`: those of the VM, which is where the shipped numbers come from).

## E5. More models (Colab, GPU)

Notebook section 12, or `python experiments/deep_models.py --seeds 5`:

| Model | Kind | Learns from |
|---|---|---|
| CNN | 1-D convolutions of widths 3, 5, 7 | benign and attack |
| GRU, LSTM | bidirectional recurrent networks | benign and attack |
| Transformer | two encoder layers | benign and attack |
| BERT | four encoder layers, pretrained as a masked language model on the training traces, then fine-tuned | traces, then labels |
| DeepLog | LSTM model of the next operation; alarms on surprise | benign only |
| SVM, XGBoost | on the same TF-IDF n-grams as LR and RF | benign and attack |

All on the paired recordings of the laptop (every view; trained on the syscall path, and with
`--regimes syscall all` also on every path) and on
every public dataset (every rewrite), 5 seeds each, with accuracy, F1, FPR, AUC and
training time. Results are saved after every model, so a disconnected session continues.
Notebook section 13 trains every detector for the laptop, and section 14 scores the E6b
windows with all of them.

## E6. Deployment

Train on everything recorded on this laptop, including the real programs alone, so that
normal fio or PostgreSQL work is not foreign to the model:

```bash
D=(data/laptop_train.jsonl.gz data/laptop_real.jsonl.gz data/laptop_real_mixed.jsonl.gz)   # bash and zsh
python -m deadringer train "${D[@]}" --detector LR --view object  --paths all     -o models/lr-object.joblib
python -m deadringer train "${D[@]}" --detector LR --view syscall --paths syscall -o models/lr-syscall.joblib
python -m deadringer train "${D[@]}" --detector RF --view object  --paths all     -o models/rf-object.joblib
python -m deadringer train "${D[@]}" --detector RF --view syscall --paths syscall -o models/rf-syscall.joblib
```

Train and score with the same Python (the venv): a model saved by one scikit-learn
version and loaded by another gives `InconsistentVersionWarning` and may score wrongly.

The models above are for use on a host: the object view gets every path because nothing speaks
against it there. They are **not** a fair comparison of views, because `rf-object` has learned from four
times as many recordings as `rf-syscall`, `io_uring` ones among them. For E6b train the views on the same
recordings, once per regime:

```bash
for r in syscall all; do for d in RF XGB LR; do for v in object unified syscall; do
  python -m deadringer train "${D[@]}" --detector $d --view $v --paths $r -o models/$r/$(echo $d | tr A-Z a-z)-$v.joblib
done; done; done
```

A live demonstration in one terminal. A background shell runs normal work on both paths,
then a benign and an attack script on `uringq`, while `watch` scores 5-second windows:

```bash
sudo -v
for m in lr-object lr-syscall; do
  echo "===== $m ====="
  bash -c 'echo $$ > /tmp/demo.pid; sleep 8
   fio --name=t --directory=/tmp --rw=randread --size=8m --ioengine=psync --output=/dev/null; sleep 6
   fio --name=t --directory=/tmp --rw=randread --size=8m --ioengine=io_uring --iodepth=8 --output=/dev/null; sleep 6
   echo x | build/workload uringq 777 benign > /dev/null; sleep 6
   echo x | build/workload uringq 778 attack exfil > /dev/null; sleep 6' &
  sleep 1
  sudo .venv/bin/python -m deadringer watch -m models/$m.joblib --pid $(cat /tmp/demo.pid) --interval 5
  rm -rf /tmp/deadringer.*
done
```

On the laptop (26 Dec 2026) the object model scored the four windows 0.07, 0.05, 0.54 and
0.97; the syscall model 0.04, 0.04, 0.94 and 0.98. The syscall model does not go quiet on
the io_uring attack: it alarms on every io_uring script, benign or not, so its score no
longer says anything about the attack. One window per class proves nothing, which is what
E6b is for.

### Calibrate the threshold on this host

`watch` alarms at the detector's own threshold (0.5 for LR and RF) unless the model holds
a calibrated one. Calibrate from normal work only, live or from benign recordings:

```bash
sudo .venv/bin/python -m deadringer calibrate -m models/lr-object.joblib --pid $(pgrep -o postgres) \
     --windows 120 --interval 5 --fpr 0.01 -o models/lr-object-host.joblib          # root, 10 minutes
python -m deadringer calibrate -m models/lr-object.joblib --data data/laptop_test.jsonl.gz --fpr 0.01 \
     -o models/lr-object-cal.joblib
```

The threshold is the lowest score at which at most `--fpr` of the benign windows would
alarm; with fewer than `1/fpr` windows it is just above the highest benign score, and the
command says so. `watch`, `detect` and `score` then use it unless `--threshold` is given.

### Judge each process on its own

On a busy host one window holds the work of dozens of processes, and a short attack drowns in it. With `--per-process`
the unit is one process, from its exec on:

```bash
sudo .venv/bin/python -m deadringer calibrate -m models/lr-object.joblib --pid $(cat /tmp/demo.pid) \
     --per-process --windows 240 --interval 5 -o models/lr-object-host.joblib     # root, 20 minutes
sudo .venv/bin/python -m deadringer watch -m models/lr-object-host.joblib --pid $(cat /tmp/demo.pid) --per-process
```

Calibration stores a threshold for each program that ran, known by the file it executes: the highest score of its own
normal work plus 1 in log-odds. It only ever raises the default threshold of 0.5, which every other program gets. Use the object view with its counts here: alone, a process has no background
in its counts. `experiments/per_process.py` measures the gain on recorded windows (`docs/results/per_process`), and
`experiments/soak.py --per-process` on a busy host.

### E6b. The live detector, window by window

`experiments/watch_eval.py` repeats the demonstration many times with a known answer for
each window. A trial is a fresh shell that the sensor follows from its start. It runs a
background program (nothing, fio with system calls, or fio with io_uring, rate-limited) for
two windows; in one of them, at a random moment, it runs one benign or one attack script
on one I/O path. Calibration trials use benign scripts with their own seeds. Every window
is saved unscored, so all models are judged on the same windows.

```bash
sudo .venv/bin/python experiments/watch_eval.py record -o data/laptop_watch.jsonl.gz       # root, ~20 min
python experiments/watch_eval.py score data/laptop_watch.jsonl.gz \
     -m models/syscall/*.joblib --fpr 0.05 -o results/watch_eval                                # equal training: syscall path
python experiments/watch_eval.py score data/laptop_watch.jsonl.gz \
     -m models/all/*.joblib --fpr 0.05 -o results/watch_eval_all                                # equal training: every path
```

`score` compares the object view with the syscall and the unified view of the same detector, and warns
when two models did not learn from the same recordings. The threshold is set on all calibration
windows, half of which hold only background work, so the false-alarm rate on benign *script* windows
can exceed `--fpr`; `--calibrate-on script` sets it on script windows alone. Script windows below
`--min-events` get no verdict and are counted in `script_windows_skipped`.

Defaults: 6 test scripts per class, path and background, 4 calibration scripts per path
and background, 2-second windows: 192 trials, 384 windows (the pilot). A first main run had
18 new seeds per class (36 scripts, each beside all three backgrounds); it was too small. The main
run gives every script one background instead of three, which makes 300 scripts in about 110 minutes:

```bash
i=2; for b in none fio-psync fio-uring; do
  sudo .venv/bin/python experiments/watch_eval.py record -n 50 --n-cal 12 --backgrounds $b \
     --first-seed 8${i}0001 --cal-seed 7${i}0001 -o data/laptop_watch_big_$b.jsonl.gz; i=$((i+1)); done
python experiments/watch_eval.py merge data/laptop_watch_big_{none,fio-psync,fio-uring}.jsonl.gz -o data/laptop_watch_big.jsonl.gz
python experiments/live_tests.py      # differences between views, bootstrap over scripts, Holm-adjusted
python experiments/no_counts.py       # LR and RF on the object view without its operation counts
```

A background other than fio tests whether the live-window result depends on the one program that is also in training.
`--backgrounds build` compiles a small C file in a loop (many header reads and an object write, all system calls, never
io_uring). It is off by default; recorded on its own and scored with the frozen models of the same regime:

```bash
sudo python experiments/watch_eval.py record -n 50 --n-cal 12 --backgrounds build \
     --first-seed 1240001 --cal-seed 1340001 -o data/kvm_watch_build.jsonl.gz       # root, ~37 min
python experiments/watch_eval.py score data/kvm_watch_build.jsonl.gz -m models/syscall/*.joblib --fpr 0.05 \
     -o results/watch_build_syscall
```

Fix the models and `--fpr` before the main run, and do not retrain between the two.
`score` reports, per model and path: window AUC with a bootstrap interval, the attack
detection rate and the false-alarm rate on benign scripts at the calibrated threshold,
false alarms per hour on background-only windows with an exact Poisson interval, scoring
time per window, and exact McNemar tests between every pair of models. It writes
`summary.json`, `window_scores.csv` and `window_scores.png`.

Answers: does the object view keep separating attacks from benign work inside short
windows full of unrelated I/O, at a threshold set without seeing an attack, while the
syscall view loses the separation on io_uring paths.

## E7. Rule baselines (laptop, seconds)

What a rule engine catches when the same attack moves to io_uring. Four baselines, set on
the syscall path like the learned detectors:

| Baseline | Sees | Stands for |
|---|---|---|
| `rules-syscall` | system calls | Falco and other syscall monitors: rate rules on writes, renames, deletions, connections, sends |
| `rules-lsm` | LSM hooks | Tetragon with LSM or `security_*` hooks: the same rules, also for io_uring requests |
| `rules-lsm-once` | LSM hooks, repeated connects counted once | the same without an artefact: `io_uring` calls `socket_connect` twice per connect |
| `ring-rule` | `io_uring_setup` | the rule published against io_uring evasion: alarm on every ring |

Thresholds are the 99th percentile of benign training episodes; no attack label is used.
These emulate the rule logic on the recorded events, not the products themselves.

```bash
python experiments/rules.py --train data/laptop_train.jsonl.gz --test data/laptop_test.jsonl.gz \
     --programs data/laptop_real.jsonl.gz data/laptop_real_mixed.jsonl.gz -o results/rules.json
```

To judge them on the E6b windows too:

```bash
for v in syscall lsm; do python -m deadringer train data/laptop_train.jsonl.gz --detector Rules --view $v --paths syscall -o models/rules-$v.joblib; done
python -m deadringer train data/laptop_train.jsonl.gz --detector RingRule --view syscall --paths syscall -o models/ringrule-syscall.joblib
python experiments/watch_eval.py score data/laptop_watch_big.jsonl.gz -m models/rf-object.joblib models/rf-syscall.joblib \
     models/rules-syscall.joblib models/rules-lsm.joblib models/ringrule-syscall.joblib -o results/watch_eval_rules
```

## E7b. Falco and Tetragon themselves (laptop, root, ~15 minutes each)

E7 emulates rule logic on deadringer's recordings; this runs the products on the same
scripts. Install both once (official tarballs; versions from their release pages):

```bash
mkdir -p ~/tools && cd ~/tools
FV=$(curl -s https://api.github.com/repos/falcosecurity/falco/releases/latest | grep -m1 '"tag_name"' | cut -d'"' -f4)
curl -LO https://download.falco.org/packages/bin/x86_64/falco-$FV-x86_64.tar.gz
tar -xf falco-$FV-x86_64.tar.gz && sudo cp -R falco-$FV-x86_64/* /
TV=$(curl -s https://api.github.com/repos/cilium/tetragon/releases/latest | grep -m1 '"tag_name"' | cut -d'"' -f4)
curl -LO https://github.com/cilium/tetragon/releases/download/$TV/tetragon-$TV-amd64.tar.gz
tar -xf tetragon-$TV-amd64.tar.gz && (cd tetragon-$TV-amd64 && sudo ./install.sh)
```

Then, from `~/deadringer`, one product at a time (Tetragon runs as a service):

```bash
sudo systemctl stop tetragon
sudo .venv/bin/python experiments/products.py record falco -o data/laptop_falco.jsonl.gz
sudo systemctl start tetragon
sudo .venv/bin/python experiments/products.py record tetragon -o data/laptop_tetragon.jsonl.gz
sudo systemctl disable --now tetragon
python experiments/products.py score data/laptop_falco.jsonl.gz data/laptop_tetragon.jsonl.gz -o results/products.json
```

Falco runs with its modern eBPF driver and default rules, plus a tap rule that copies
every system call of the workload to its output. Tetragon gets a TracingPolicy of kprobes
on the LSM functions of file and socket access, restricted to the workload binary; the
policy file is removed afterwards. 150 seeds, one benign and one attack script each, on
every path: 1,200 scripts per product. The first 60% of seeds train the detectors on the
syscall path, the rest test them on every path.

## E8. An adaptive attacker (laptop, root, ~15 minutes)

An attacker who knows how the object view works keeps each goal but changes its shape:

| Level | What changes |
|---|---|
| `slow` | a third as many files per attack segment |
| `mimic` | each object gets a benign life cycle: rewrite as an atomic save, exfiltration as a sync, sweep as an index of existing files, wipe as a clean-up, beacon as a fetch |
| `both` | slow and mimic |
| `truncate` | the wipe empties files instead of overwriting them (E8c) |
| `mmap` | files are read and overwritten through mappings, which the default sensor does not see (E8c) |

The same seeds give one benign script and the attack at every level, on every path. The
models are the ones already trained and have never seen an adaptive attack; `--retrain`
fits each again with adaptive attacks of other seeds added.

```bash
sudo .venv/bin/python experiments/adaptive.py record -o data/laptop_adaptive.jsonl.gz
python experiments/adaptive.py score data/laptop_adaptive.jsonl.gz \
     -m models/rf-object.joblib models/rf-syscall.joblib models/lr-object.joblib \
     --retrain --train-data data/laptop_train.jsonl.gz data/laptop_real.jsonl.gz data/laptop_real_mixed.jsonl.gz \
     -o results/adaptive
```

Defaults: 100 test seeds and 100 training seeds, 3,200 recordings. The answer is a curve:
how much of the separation is left as the attacker imitates more, and whether training
on adaptive attacks wins it back. At `both`, a rewrite is an atomic save of a few files:
the same operations, on the same kinds of objects, as a benign save. What remains then is
the target (user documents rather than temporary files), not the shape, and the paper
should say how far behaviour alone can go.

`score` prints the AUC of each family. At `mimic`, the exfiltration and the beacon run the same code as
the benign sync and fetch, so the pooled AUC averages attacks that can be told apart with attacks that
cannot.

## E8b. A defence: where the files are (laptop, root, ~30 minutes)

Most mimicking attacks keep a benign shape but not a benign target: the wipe empties the
user's documents instead of temporary files, the sweep reads configuration instead of
documents. From 0.8 the sensor also records, for every file event, the inode number of the
directory the file is in (or is moved to); the collector names these directories (`user`,
`config`, `scratch`, `work`). The `objdir` view adds that class to each object's life cycle.
It needs new recordings, so rebuild the sensor and record a training set and a new E8 set:

```bash
make sensor
sudo .venv/bin/python -m deadringer collect -n 1000 --first-seed 70001 -o data/laptop_train_dir.jsonl.gz
sudo .venv/bin/python experiments/adaptive.py record --first-seed 920001 --train-seed 970001 -o data/laptop_adaptive_dir.jsonl.gz
for v in unified object objdir; do python -m deadringer train data/laptop_train_dir.jsonl.gz --detector RF --view $v --paths all -o models/rf-$v-dir.joblib; done
python experiments/adaptive.py score data/laptop_adaptive_dir.jsonl.gz -m models/rf-{unified,object,objdir}-dir.joblib \
     --against rf-unified-dir --retrain --train-data data/laptop_train_dir.jsonl.gz -o results/adaptive_dir
```

The models learn from the same recordings, so between `object` and `objdir` the difference is the directory
class alone. `--against` tests the AUC of every other model against the unified view (bootstrap over seeds, Holm). Expect it to help where the attack's target differs from the benign behaviour it
copies, and not where target and shape are both shared: a rewrite done as an atomic save
of user files, an exfiltration done as a sync. Those cannot be told apart from behaviour.

On a real host the classes come from a path map (home directory, configuration and key
files, temporary and cache directories); the sandbox's six directories stand for them here.

## E8c. Mapped files (laptop, root)

A program that maps a file and changes it in memory never triggers `file_permission`: the default sensor
sees the open and the rename, not the overwrite. First the blind spot, with the models of the paper:

```bash
make && make sensor
sudo .venv/bin/python experiments/adaptive.py record --levels none mmap --first-seed 930001 --train-seed 980001 \
     -o data/laptop_mmap_blind.jsonl.gz                                                          # root
python experiments/adaptive.py score data/laptop_mmap_blind.jsonl.gz -m models/rf-object.joblib -o results/mmap_blind
```

The unified view needs no new hook, because it sees the `mmap` and `ftruncate` calls. Whether it uses them is another
question: score the same recordings with `models/all/rf-unified.joblib --retrain` (`mmap_unified`, `truncate_unified`).

Then with the hooks on file mappings and truncation (below). They add tokens, so they need their own training set:

```bash
sudo .venv/bin/python -m deadringer collect -n 1000 --first-seed 80001 --mmap --truncate \
     -o data/laptop_train_hooks.jsonl.gz                                                         # root
sudo .venv/bin/python experiments/adaptive.py record --levels none mmap --mmap --truncate --first-seed 930001 \
     --train-seed 980001 -o data/laptop_mmap_seen.jsonl.gz                                      # root
python -m deadringer train data/laptop_train_hooks.jsonl.gz --detector RF --view object -o models/rf-object-mmap.joblib
python experiments/adaptive.py score data/laptop_mmap_seen.jsonl.gz -m models/rf-object-mmap.joblib \
     --retrain --train-data data/laptop_train_hooks.jsonl.gz -o results/mmap_seen
```

No benign script of the generator maps files, so a detector retrained here may learn that any mapping is an
attack. Record programs that map files for a living before claiming more than visibility.

**Truncation.** Emptying a file with `ftruncate` is no write to `file_permission` either. The same two runs with
`--levels none truncate` and other seeds (940001, 990001), first without and then with the two hooks, measure
that blind spot; every attack script then holds the wipe that truncates. One model trained with both hooks
serves both experiments. Benign scripts truncate too, when they open a file that exists with `O_TRUNC` (a
second backup, a rotated log), so truncation as such is not a sign of an attack there.

## E9. A real io_uring rootkit (disposable VM)

Every live attack here is simulated. ARMO published Curing, a proof of concept that works over `io_uring` only.
To measure whether a trained detector notices it, use a virtual machine that you delete afterwards: a
snapshot, no shared folders, no network beyond a host-only link, and only on machines that are yours. Build
it as its own README says, build the sensor inside the VM, copy a trained model in, and score the client:

```bash
sudo .venv/bin/python -m deadringer detect -m models/rf-object.joblib -- ./path/to/the/client              # root
sudo .venv/bin/python -m deadringer detect -m models/rf-syscall.joblib -- ./path/to/the/client             # root
```

Run benign programs of the same VM through the same command, or an alarm says nothing. Expect misses: the
detectors do not generalise to attack families they have not seen.

## What to send back

1. The output of `check`, `demo` and `make test`.
2. `results/` from E1-E3 and E6b (`results/watch_eval/`), and `data/laptop_watch.jsonl.gz`.
3. From Colab: `deadringer-results.zip` (section 15).

## Safety

The attack scripts simulate I/O patterns: they overwrite filler files in their own
temporary folder and send data only to a listener on 127.0.0.1. Nothing here is malware.
The malware dataset holds traces, not binaries. The LSM programs only observe.
