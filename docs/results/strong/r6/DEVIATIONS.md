# Round 6: deviations from PROTOCOL.md

Each written when it happened, before the results it touches were seen.

1. **T1, ordinary programs** (see T1_RECORDINGS.md): `nc`, `nc_file` and `awk` could not run in every seed on the
   laptop; the test holds the runs that did record.
2. **T3, Curing without the document condition** (2 January 2027, 19:38, before the runs): the lab VM has the Curing
   servers for shadow, hostname and empty, built on 29 December, but none for document, and how they were built is
   not recorded here. Curing was run with `CONDS="shadow hostname empty"` (commit 196bfd8, which only lets the
   conditions be narrowed); RingReaper with all four, its servers being `experiments/r6_servers/`. Prediction 9's
   document part is therefore tested on RingReaper only. The lab repo stayed on its own branch, with its files; round 6
   ran from a separate worktree (`~/dr6`, detached at origin/round6) that uses the same virtual environment.
3. **T2 on the busy-host guest** (kernel 7.0.0-48, Ubuntu 26.04.1), 2 January 2027, 20:38: `enforce_check.py` passed
   30 of 31 checks. The failed one: `all: cat, not allowed, cannot read the secret`. A second run, made only to name
   the failed check, gave the same. Cause, found after: on this Ubuntu `cat` and `head` are the same file, the
   multi-call binary of uutils coreutils (`/usr/lib/cargo/bin/coreutils/{cat,head}`, one inode, 6993, with 116
   links), so allowing `head` allowed `cat`. Prediction 8 failed on this kernel. It is a limit of an allow list by
   executable, not of the refusal: every other check passed there, the four paths in each mode included. On hosts
   whose base tools are one binary (uutils, busybox) `--enforce all` cannot tell them apart.
4. **The family list grew** (found 2 January 2027, 21:10, during round 7's work, before the soak's results): round 6
   added `agent` to `collect.ATTACKS`, which other experiments read too. The round-6 soak (T5, started 20:45) draws
   its attack scripts from that list, so its attacks rotate over six families, `agent` among them, not five as in
   round 4. Experiments on older recordings (cross_machine, paper, rules, watch_eval) now use `ATTACKS_R1`, the
   original five (commit on round6 and round7). The same check found that `Processes.add` failed on events without a
   place (a test case only; every sensor gives one).
