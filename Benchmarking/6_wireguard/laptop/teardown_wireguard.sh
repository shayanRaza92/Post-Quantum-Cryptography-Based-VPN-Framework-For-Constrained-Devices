#!/usr/bin/env bash
# Stops the benchmark tunnel and removes its config. The keys in laptop/keys/ are kept
# (delete that folder and esp32_wg_bench/wg_keys.h yourself if you want them gone).
set -euo pipefail
sudo wg-quick down wgbench 2>/dev/null || echo "wgbench was not up"
sudo rm -f /etc/wireguard/wgbench.conf
echo "WireGuard benchmark tunnel removed."
