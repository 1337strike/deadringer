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
