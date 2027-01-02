# Round 4: decisions made before the final cross-validation

Written on 2 January 2027, after the cross-validation on the emulated machine's training data (`check_vm.json`) and
before the laptop's training recordings, the sequence models and any test recording.

## The rule that picks the model changes

Rounds 1 to 3 picked the model with the highest mean share of attacks caught at 5% false alarms, among models that
flag at most 1% of ordinary processes **at a score of 0.5**.

Since round 3 an alarm is raised at a threshold calibrated on benign scripts, not at 0.5. In `check_vm.json` every
model of the profile view flags between 1.1% and 1.8% of ordinary processes at 0.5, most of them `git`, and only RF on
the object view stays under 1%, with the lowest share caught (0.550 against 0.760 to 0.793).

From round 4 on, the 1% applies **at the 5% threshold** of the cross-validation (`ordinary_alarms_5pct`), where the alarm
is raised. The decision was taken by the authors after seeing `check_vm.json`; it is reported here for that reason.
The model is picked by this rule on the final cross-validation (emulated machine and laptop together, sequence models
included), which nobody has seen yet.
