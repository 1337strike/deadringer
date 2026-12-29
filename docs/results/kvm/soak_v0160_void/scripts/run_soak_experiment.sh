#!/usr/bin/env bash
set -euo pipefail
trap 'rc=$?; touch /tmp/soak_work/stop.flag 2>/dev/null || true; echo "$rc" > /home/ubuntu/guest-logs-soak/soak.rc; date -Iseconds >> /home/ubuntu/guest-logs-soak/soak_timestamps.log; tmux wait-for -S soak_done || true' EXIT

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PYTHONUNBUFFERED=1
cd /home/ubuntu/deadringer-soak
mkdir -p logs models_cal /home/ubuntu/guest-logs-soak
rm -f logs/*.jsonl logs/*.log logs/*.sha256 models_cal/*.joblib

echo "[$(date -Iseconds)] Starting mixed developer + PostgreSQL workload shell" | tee /home/ubuntu/guest-logs-soak/soak_timestamps.log
./run_workload.sh > logs/workload_stdout.log 2>&1 &
WORK_PID=$!
echo "WORK_PID=$WORK_PID" | tee -a /home/ubuntu/guest-logs-soak/soak_timestamps.log

for i in $(seq 1 60); do
  [ -f /tmp/soak_work/ready.flag ] && break
  sleep 1
done
test -f /tmp/soak_work/ready.flag

echo "[$(date -Iseconds)] Phase 1/3: Calibrating rf-object on 120 x 5s normal windows (--fpr 0.01)" | tee -a /home/ubuntu/guest-logs-soak/soak_timestamps.log
sudo /home/ubuntu/deadringer-soak/.venv/bin/python -m deadringer calibrate \
     -m models_frozen/rf-object.joblib \
     --pid "$WORK_PID" --windows 120 --interval 5 --fpr 0.01 \
     -o models_cal/rf-object-host.joblib 2>&1 | tee logs/01_calibrate.log

echo "[$(date -Iseconds)] Phase 2/3: Starting 2.0-hour (7200s) live watch --log soak test" | tee -a /home/ubuntu/guest-logs-soak/soak_timestamps.log
sudo /home/ubuntu/deadringer-soak/.venv/bin/python -m deadringer watch \
     -m models_cal/rf-object-host.joblib \
     --pid "$WORK_PID" --interval 5 --min-events 50 \
     --log logs/soak_watch_normal.jsonl > logs/02_watch_normal_stdout.log 2>&1 &
WATCH1_PID=$!

sleep 7200
echo "[$(date -Iseconds)] Sending SIGINT to stop 2.0-hour normal watch cleanly" | tee -a /home/ubuntu/guest-logs-soak/soak_timestamps.log
sudo pkill -INT -f "deadringer watch.*soak_watch_normal.jsonl" || true
wait "$WATCH1_PID" || true
sha256sum logs/soak_watch_normal.jsonl | tee logs/soak_watch_normal.sha256

echo "[$(date -Iseconds)] Phase 3/3: Starting post-soak positive-control watch (~3 min)" | tee -a /home/ubuntu/guest-logs-soak/soak_timestamps.log
sudo /home/ubuntu/deadringer-soak/.venv/bin/python -m deadringer watch \
     -m models_cal/rf-object-host.joblib \
     --pid "$WORK_PID" --interval 5 --min-events 50 \
     --log logs/soak_watch_posctrl.jsonl > logs/03_watch_posctrl_stdout.log 2>&1 &
WATCH2_PID=$!

sleep 10
touch /tmp/soak_work/run_posctrl_trigger
for i in $(seq 1 60); do
  [ -f /tmp/soak_work/posctrl_done.flag ] && break
  sleep 5
done
sleep 8
sudo pkill -INT -f "deadringer watch.*soak_watch_posctrl.jsonl" || true
wait "$WATCH2_PID" || true
sha256sum logs/soak_watch_posctrl.jsonl | tee logs/soak_watch_posctrl.sha256

echo "[$(date -Iseconds)] Stopping workload shell cleanly" | tee -a /home/ubuntu/guest-logs-soak/soak_timestamps.log
touch /tmp/soak_work/stop.flag
wait "$WORK_PID" || true
echo "[$(date -Iseconds)] Soak experiment completed cleanly" | tee -a /home/ubuntu/guest-logs-soak/soak_timestamps.log
