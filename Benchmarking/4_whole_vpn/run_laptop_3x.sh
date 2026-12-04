#!/usr/bin/env bash
# Runs the laptop-side gateway benchmark (tests L0-L6) 3 times for one VPN and keeps each run.
#   bash run_laptop_3x.sh pqc          (or: bash run_laptop_3x.sh classical)
# Plug the laptop in and select the Performance power mode first: on battery / power-saver the
# CPU is slowed down and every laptop timing would look worse.
set -euo pipefail
cd "$(dirname "$0")"
VPN="${1:-}"
if [ "$VPN" != "pqc" ] && [ "$VPN" != "classical" ]; then
  echo "Usage: bash run_laptop_3x.sh pqc   or   bash run_laptop_3x.sh classical"; exit 1
fi
PY="${PY:-../../.venv/bin/python}"   # FYP/.venv (cryptography 51): see FYP/requirements.txt
[ -x "$PY" ] || { echo "Make the Python environment first: cd FYP && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"; exit 1; }
if [ "$(cat /sys/class/power_supply/A*/online 2>/dev/null | head -1)" = "0" ]; then
  echo "The laptop is on battery. Plug it in (and choose Performance mode), then run this again."; exit 1
fi
for i in 1 2 3; do
  out="results/$VPN/laptop_gateway_results_run$i.csv"
  if [ -e "$out" ]; then echo "$out already exists, skipping"; continue; fi
  echo "=== $VPN laptop run $i of 3 ==="
  "$PY" gateway_benchmark.py --vpn "$VPN"
  mv "results/$VPN/laptop_gateway_results.csv" "$out"
  sleep 10
done
echo "Done: results/$VPN/laptop_gateway_results_run{1,2,3}.csv"
