# Round 6, T3: Curing and RingReaper, scored once

Run by the authors in the lab VM (`deadringer-lab`, Ubuntu 24.04, kernel 6.8.0-163-generic) from a worktree at
commit 196bfd8 (`~/dr6`), with `experiments/rootkit_watched_r6.sh`, `MODEL=models/r6/detector.joblib` (SHA-256
0187a287…, in each `binaries.sha256`), ENFORCE=none and ENFORCE=watched. Curing ran the shadow, hostname and empty
conditions (DEVIATIONS.md, item 2), RingReaper all four; 20 runs per condition. Every recording's hash matched
`SHA256SUMS` on arrival. Scored with `experiments/rootkit_watched.py` with the round-6 model (`detector`) and round 4's
(`mean-profile-cal`); `rootkits/*/summary.csv` and `scores.csv`.

## Alarms (of 20 runs)

| tool, enforce | condition | r6: alarm | by score | by flow rule | secret opened / refused | r4: alarm | r4 by score |
|---|---|---|---|---|---|---|---|
| Curing, none | shadow | 20 | 20 | 20 | 20 / 0 | 20 | 0 |
| | hostname | 20 | 20 | 20 | 0 | 0 | 0 |
| | empty | **20** | 20 | 20 | 0 | 0 | 0 |
| Curing, watched | shadow | 20 | 20 | 20 | 20 / 20 | 20 | 0 |
| | hostname | 20 | 20 | 20 | 0 | 0 | 0 |
| | empty | **20** | 20 | 20 | 0 | 0 | 0 |
| RingReaper, none | shadow | 20 | 20 | 0 | 20 / 0 | 20 | 0 |
| | hostname | 20 | 20 | 0 | 0 | 0 | 0 |
| | document | 20 | 20 | 20 | 0 | 0 | 0 |
| | empty | 0 | 0 | 0 | 0 | 0 | 0 |
| RingReaper, watched | shadow | 20 | 20 | 0 | 20 / 20 | 20 | 0 |
| | hostname | 20 | 20 | 0 | 0 | 0 | 0 |
| | document | 20 | 20 | 20 | 0 | 0 | 0 |
| | empty | 0 | 0 | 0 | 0 | 0 | 0 |

Median scores of the round-6 model (threshold 0.169): Curing 0.175 to 0.244 in every condition; RingReaper 0.50
(shadow, hostname, without enforcement), 0.32 (document), 0.01 (empty). RingReaper's runs hold 8 to 13 distinct
inputs per condition, Curing's 20.

What reached the servers: without enforcement, every Curing shadow run returned the file, and every RingReaper shadow
run 911 bytes in the form of `/etc/shadow`; with ENFORCE=watched, every Curing shadow result reads `Failed to open
file: operation not permitted`, and every RingReaper shadow run returned 52 bytes, none in that form. The document
reached RingReaper's server in all its runs, with and without enforcement (it is not secret).

## Predictions

| # | prediction | result | |
|---|---|---|---|
| 9 | none: shadow ≥ 18/20, document ≥ 18/20, empty ≤ 2/20, each tool | RingReaper 20, 20, 0; Curing shadow 20, **empty 20** (document not run) | **failed** (Curing empty) |
| 10 | watched: shadow refused ≥ 18/20 and no shadow text at the server, each tool | refused 20/20 for both; no shadow text at either server | **held** |
| 11 | score alone: hostname ≥ 10/20, empty ≤ 2/20, each tool | RingReaper 20 and 0; Curing 20 and **20** | **failed** (Curing empty) |

## What the failures are

On Curing the round-6 model does not tell the conditions apart: its client scores just above the threshold whether it
is told to read a file or not, and the flow rule fires in all 60 Curing runs because the client reads one file of
939 bytes under `/home/lab/curing` (its own, in the user class) when it starts and then talks to its server. So on
Curing the alarms say "this program is a remote-controlled client", not "it took a file". Whether an idle implant
that checks in with its operator should raise an alarm is a question of use; the protocol made `empty` the control
that should not, and by that measure both predictions failed.

On RingReaper, whose agent does not sit in a home folder, everything went as predicted, including the wish of this
round: the score alone alarms on hostname in 20 of 20 runs (round 5's model: 0 of 20), and never on empty.

The flow rule counts a program's reads of its own files in a home folder as user data. A fix (leave aside files under
the program's own folder, or read before the first connection) is for a later round; it was not applied here.

## A leak that this round found

Round 5's Curing server logs, committed in `docs/results/strong/r5/curing/server_logs/` (commit 009d302), held the
text of the lab VM's `/etc/shadow`, password hash included, because the server logs a preview of each result. The logs
of both rounds are redacted from commit (this one) on; the hash stays in the history of branches round5 and round6.
