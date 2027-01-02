cd /home/claude/vm/dr; P=/root/.claude-science/cc/042486f3ed904967/compute.envs/env/sk110.0d15a4519f9a/bin/python3
mkdir -p /tmp/out; uname -r; date
$P -W ignore experiments/parity.py -m /home/claude/deadringer/models/r4/mean-profile-cal.joblib -o /tmp/out/parity6.json --from-exec --sizes --first-seed 8990001 --paths syscall uring uringq sqpoll 2>&1 | tail -60
date; echo BEGIN64; base64 -w 200 /tmp/out/parity6.json; echo END64
