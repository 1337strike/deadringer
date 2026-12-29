# Pre-Registration Protocol: Dead Ringers KVM Guest Replication

- **Date:** 2026-12-28 (`2026-12-28T23:54:00+07:00`)
- **Repository:** `~/deadringer`, tag `v0.15.1` (commit `bfb78b9676c65d2a5a24b4eb330c67eb9bc20e4f`)
- **Policy:** All source code (`src/`, `deadringer/`, `experiments/`, `Makefile`, `laptop.sh`) and existing artefacts (`data/`, `models/`, `docs/`) remain unmodified. Frozen model checksums are recorded in `results/kvm/models.sha256`. This protocol is hashed into `results/kvm/PROTOCOL.sha256` before any recording begins and will not be edited afterwards; any runtime deviations or technical incidents will be recorded in `results/kvm/LOG.md`.

## 1. Host and Guest Settings

### Host (Scoring Only)
- **OS & Kernel:** Arch Linux x86_64, Linux `7.3.11-arch1-2`
- **CPU:** Intel(R) Core(TM) i7-10610U CPU @ 1.80GHz (4 cores, 8 threads, VT-x)
- **Memory:** `MemTotal` 16,116,668 kB (`15.37 GiB`), 16 GiB swap
- **Hypervisor:** QEMU `11.2.0` (`qemu-system-x86_64`, `qemu-img`) with `/dev/kvm`
- **Python Environment (`.venv/bin/python`, Python `3.12.10`):**
  - `numpy==2.5.5`
  - `scipy==1.18.1`
  - `scikit-learn==1.10.0`
  - `xgboost==3.5.0`
  - `joblib==1.6.0`
  - `matplotlib==3.11.2`

### Guest VM (Recording Only)
- **Base Image:** Ubuntu Server 26.04 LTS cloud image (`ubuntu-26.04-server-cloudimg-amd64.img`) from `https://cloud-images.ubuntu.com/releases/26.04/release/`, verified against published `SHA256SUMS`
- **VM Storage Location:** `~/vm/deadringer-kvm` (outside the repository)
- **QEMU Flags:** `qemu-system-x86_64 -enable-kvm -cpu host`, 4 vCPUs (`-smp 4`), 6 GB (`6144 MiB`) RAM (adjusted from 8 GB because host usable RAM is 15.37 GiB < 16 GiB with ~5.5 GiB active on host), 30 GB virtio disk
- **Networking & Isolation:** User-mode networking with SSH forwarded on `127.0.0.1:2222` only; no network bridge, no shared folders, dedicated SSH keypair generated specifically for this guest
- **Guest Verification Requirements:**
  - `systemd-detect-virt` outputs `kvm`
  - `bpf` enabled in `/sys/kernel/security/lsm`
  - `/proc/sys/kernel/io_uring_disabled` equals `0`
  - Code transferred via `git archive v0.15.1 -- . ':(exclude)data'` over SSH into `~/deadringer` (no `.git`, no `data/`, no `models/`)
  - `make && make sensor`, `sudo python3 -m deadringer check` (all required and eBPF checks `[ok]`), `python3 -m pytest -q tests` passing, 40-episode smoke test verified (`l:` LSM events on all episodes, `u:` io_uring events on `uring` episodes) and deleted, clean powered-off snapshot created prior to Phase 3 recordings

## 2. Seeds and Sample Sizes

None of these seed ranges was used in previously published laptop or VM recordings:

| Recording | Test or train seeds | Calibration seeds | Size |
|---|---|---|---|
| Smoke test (not reported) | from 1490001 | | 5 per class |
| Paired, training | from 1400001 | | 1,000 per class |
| Paired, test | from 1500001 | | 500 per class |
| Live, no background | from 1210001 | 1310001 | n=50, n-cal=12 |
| Live, fio on system calls | from 1220001 | 1320001 | n=50, n-cal=12 |
| Live, fio on io_uring | from 1230001 | 1330001 | n=50, n-cal=12 |

## 3. Recording and Scoring Commands

### Guest Recording (one at a time inside `tmux`, logged)
```bash
sudo python3 -m deadringer collect -n 1000 --first-seed 1400001 -o data/kvm_train.jsonl.gz
sudo python3 -m deadringer collect -n 500  --first-seed 1500001 -o data/kvm_test.jsonl.gz

i=1
for b in none fio-psync fio-uring; do
  sudo python3 experiments/watch_eval.py record -n 50 --n-cal 12 --backgrounds $b \
       --first-seed 12${i}0001 --cal-seed 13${i}0001 -o data/kvm_watch_$b.jsonl.gz
  i=$((i+1))
done
python3 experiments/watch_eval.py merge data/kvm_watch_{none,fio-psync,fio-uring}.jsonl.gz -o data/kvm_watch.jsonl.gz
```

### Host Scoring (`.venv/bin/python`, no root, no hyperparameter or threshold tuning)
```bash
PY=.venv/bin/python
$PY -m deadringer evaluate data/kvm_train.jsonl.gz --test data/kvm_test.jsonl.gz -o results/kvm/paired
$PY experiments/cross_machine.py --vm data/kvm_train.jsonl.gz data/kvm_test.jsonl.gz -o results/kvm/cross_machine.json
for r in syscall all; do
  $PY experiments/watch_eval.py score data/kvm_watch.jsonl.gz -m models/$r/*.joblib --fpr 0.05 -o results/kvm/watch_eval_$r
done
$PY experiments/no_counts.py --windows data/kvm_watch.jsonl.gz -o results/kvm/no_counts.json
```

### Repetition Rule
No recording will be repeated because of undesirable detector accuracy or AUC. A recording may only be repeated due to a technical fault (process/VM crash, lost kernel events causing failure, or truncated/corrupt output file), using the exact same seeds and documented in `results/kvm/LOG.md`.

## 4. Pre-Registered Expectations

Taken from the published results:

- **E1.** LR and RF trained on the syscall path: with the `syscall` view, accuracy on `uring`, `uringq`, and `sqpoll` is at most 0.56.
- **E2.** The same detectors with the `unified` view: at most 0.56 on `uringq` and `sqpoll`.
- **E3.** The same detectors with the `object` view: accuracy differs by at most 0.02 between the four paths and is at least 0.88 on each.
- **E4.** Laptop to guest and guest to laptop, RF: E1 to E3 hold in both directions.
- **E5.** Live windows, frozen laptop models trained on the syscall path, LR and RF: the AUC over all paths is higher for `object` than for `syscall`.
- **E6.** Live windows, the same models: the AUC on the worst path is higher for `object` than for `unified`.
- **E7.** Live windows, LR trained on the syscall path: the `object` view without operation counts has a higher AUC than with them (published: 0.91 against 0.86).
