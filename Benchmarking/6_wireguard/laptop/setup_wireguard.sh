#!/usr/bin/env bash
# Sets up the laptop end of the WireGuard tunnel for the benchmark (Linux).
#
#   bash laptop/setup_wireguard.sh wlo1        # your Wi-Fi interface (see: ip -br addr)
#
# What it does:
#   1. makes two key pairs (laptop, ESP32) in laptop/keys/  (kept on later runs, so the ESP32
#      does not need re-flashing; delete the folder for new keys)
#   2. writes /etc/wireguard/wgbench.conf: laptop = 10.8.0.1/24, UDP port 51820, one peer (the ESP32 = 10.8.0.2)
#   3. starts the tunnel interface "wgbench" (wg-quick up)
#   4. opens the firewall ports if ufw is active
#   5. writes esp32_wg_bench/wg_keys.h for the ESP32 and prints the IP to put in config.h
#
# The keys are for the lab only. laptop/keys/ and wg_keys.h are in .gitignore.
# Undo everything with: bash laptop/teardown_wireguard.sh
set -euo pipefail

WIFI_IF="${1:-}"
if [[ -z "$WIFI_IF" ]]; then
  echo "usage: bash laptop/setup_wireguard.sh <wifi-interface>   e.g. wlo1 (see: ip -br addr)"
  exit 1
fi
command -v wg >/dev/null || { echo "wireguard-tools missing: sudo apt install wireguard wireguard-tools"; exit 1; }

HERE="$(cd "$(dirname "$0")" && pwd)"
KEYS="$HERE/keys"
HDR="$HERE/../esp32_wg_bench/wg_keys.h"
CONF=/etc/wireguard/wgbench.conf
WG_IF=wgbench
WG_PORT=51820

LAN_IP="$(ip -4 -o addr show dev "$WIFI_IF" | awk '{print $4}' | cut -d/ -f1 | head -n1)"
[[ -n "$LAN_IP" ]] || { echo "No IPv4 address on $WIFI_IF. Is the laptop on the Wi-Fi?"; exit 1; }

mkdir -p "$KEYS"
chmod 700 "$KEYS"
umask 077
for who in laptop esp32; do
  if [[ ! -f "$KEYS/$who.key" ]]; then
    wg genkey > "$KEYS/$who.key"
    wg pubkey < "$KEYS/$who.key" > "$KEYS/$who.pub"
    echo "made key pair: $who"
  fi
done

sudo mkdir -p /etc/wireguard
sudo tee "$CONF" >/dev/null <<EOF
# WireGuard benchmark (FYP Benchmarking/6_wireguard). Made by setup_wireguard.sh.
[Interface]
Address    = 10.8.0.1/24
ListenPort = $WG_PORT
PrivateKey = $(cat "$KEYS/laptop.key")

[Peer]
# the ESP32
PublicKey  = $(cat "$KEYS/esp32.pub")
AllowedIPs = 10.8.0.2/32
EOF
sudo chmod 600 "$CONF"

sudo wg-quick down "$WG_IF" 2>/dev/null || true
sudo wg-quick up "$WG_IF"

if command -v ufw >/dev/null && sudo ufw status | grep -q "Status: active"; then
  sudo ufw allow "$WG_PORT"/udp
  sudo ufw allow 9201:9204/tcp
  sudo ufw allow 9201:9204/udp
  echo "ufw: opened UDP $WG_PORT and ports 9201-9204"
fi

cat > "$HDR" <<EOF
#pragma once
// Made by laptop/setup_wireguard.sh. Holds a private key: never commit this file.
const char* const WG_ESP32_PRIVATE_KEY = "$(cat "$KEYS/esp32.key")";
const char* const WG_SERVER_PUBLIC_KEY = "$(cat "$KEYS/laptop.pub")";
EOF
chmod 600 "$HDR"

echo
sudo wg show "$WG_IF"
echo
echo "Done. WireGuard is up on the laptop: $WG_IF = 10.8.0.1, listening on UDP $WG_PORT."
echo "Wrote $HDR"
echo
echo ">>> In esp32_wg_bench/config.h set:   SERVER_LAN_IP = \"$LAN_IP\""
