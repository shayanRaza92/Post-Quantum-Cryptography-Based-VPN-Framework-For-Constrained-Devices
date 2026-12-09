#!/usr/bin/env bash
# Runs inside Linux (a Docker container or WSL, as root). Called by run_our_vpn_pc_handshake.sh.
#   $1 = repo copy to read from (read-only is fine), $2 = folder for the CSVs
set -e
SRC="$1"; OUT="$2"
W=$(mktemp -d)
cp -r "$SRC/Non_PQC_VPN" "$SRC/PQC_VPN" "$W/"
mkdir -p "$W/Benchmarking" && cp -r "$SRC/Benchmarking/4_whole_vpn" "$SRC/Benchmarking/tools" "$W/Benchmarking/"
# Windows checkouts have CRLF line ends, which bash refuses
tr -d "\015" < "$SRC/PQC_VPN/laptop_server/build_native_libs.sh" > "$W/PQC_VPN/laptop_server/build_native_libs.sh"
bash "$W/PQC_VPN/laptop_server/build_native_libs.sh" >/dev/null
# Packets of at most 1,500 B, as on Ethernet / Wi-Fi (the loopback default is 65,536 B)
OLD_MTU=$(cat /sys/class/net/lo/mtu)
ip link set lo mtu 1500
ethtool -K lo tso off gso off gro off >/dev/null 2>&1 || true
T="$W/Benchmarking/tools"; B="$W/Benchmarking/4_whole_vpn"
rm -f "$OUT/our_vpn_pc_handshake.csv" "$OUT/our_vpn_pc_wire.csv"
for vpn in classical pqc; do
  for run in 1 2 3; do
    python3 "$T/our_vpn_pc_handshake.py" --vpn $vpn --run $run --bench "$B" --out "$OUT/our_vpn_pc_handshake.csv"
  done
done
for vpn in classical pqc; do
  tcpdump -i lo -U -w "$W/$vpn.pcap" "tcp portrange 19100-19600" 2>/dev/null &
  TD=$!; sleep 1
  python3 "$T/our_vpn_pc_wire.py" run --vpn $vpn --n 100 --bench "$B" >/dev/null
  sleep 1; kill $TD; wait $TD 2>/dev/null || true
  python3 "$T/our_vpn_pc_wire.py" parse --vpn $vpn --pcap "$W/$vpn.pcap" --out "$OUT/our_vpn_pc_wire.csv"
done
ip link set lo mtu "$OLD_MTU"
ethtool -K lo tso on gso on gro on >/dev/null 2>&1 || true
rm -rf "$W"
