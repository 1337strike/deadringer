# Curing Experiment Protocol

## Date
2026-12-29

## Hypothesis
Object view alarms when the client reads a file and sends it out,
and not when it only connects without any command.
It cannot tell /etc/shadow from /etc/hostname — both trigger the same
LSM file_open + file_read + network hooks regardless of file sensitivity.

Expected outcome:
- shadow condition:   object view ALARM, syscall view ALARM or uncertain
- hostname condition: object view ALARM (same as shadow), syscall view similar to shadow
- empty condition:    object view no alarm, syscall view no alarm

If shadow ≈ hostname >> empty: finding is honest and valid.
If shadow ≈ hostname ≈ empty: score driven by Go+network novelty only.
If shadow > hostname ≈ empty: unexpected, would suggest file name leaks into object view.

## Setup
VM: deadringer-lab (Ubuntu 24.04, kernel 6.8.0, BPF LSM active)
20 runs per condition, 4 blocks x 5 runs, interleaved.
Models: RF syscall, RF object, LR object_nocount — trained from 2390 episodes.
