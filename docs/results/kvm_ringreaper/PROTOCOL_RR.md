# RingReaper Experiment Protocol

## Date
2026-12-30

## Hypothesis
Object view will ALARM for shadow and hostname conditions (file read + exfil via io_uring),
and NOT alarm for empty condition (connect only, no file access).
Syscall view will NOT alarm for any condition — 52.9% of ops via io_uring leaves
the syscall sequence incomplete and unrecognizable as attack.
Object view cannot distinguish /etc/shadow from /etc/hostname.
Expected: shadow ≈ hostname >> empty on object view score.
