#!/usr/bin/env bash
# Our VPN's handshake (classical and post-quantum) measured on this PC in Linux, the way strongSwan
# (test 7) and OpenVPN (test 8) were measured:
#   * time:     3 runs x 100 handshakes per build                      -> our_vpn_pc_handshake.csv
#   * the wire: 100 handshakes per build captured with tcpdump, counted as whole IP packets, like
#               tests 7 and 8 count theirs                                -> our_vpn_pc_wire.csv
# The loopback MTU is set to 1,500 B and segmentation offload is off while it runs, so messages are cut
# into packets as on Ethernet / Wi-Fi. Nothing in the repo is changed (the code is copied first).
#
#   bash Benchmarking/tools/run_our_vpn_pc_handshake.sh          # in WSL Ubuntu (needs gcc, python3 with
#                                                                #   cryptography, tcpdump, ethtool, iproute2)
#   bash Benchmarking/tools/run_our_vpn_pc_handshake.sh docker   # in a python:3.12-slim container instead
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
if [[ "${1:-wsl}" == docker ]]; then
  MSYS_NO_PATHCONV=1 docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW \
    -v "$REPO:/src:ro" -v "$HERE:/out" python:3.12-slim bash -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null && apt-get install -y -qq gcc tcpdump ethtool iproute2 >/dev/null 2>&1
    pip install -q cryptography==51.0.0 2>/dev/null
    tr -d "\015" < /src/Benchmarking/tools/our_vpn_pc_inner.sh > /tmp/inner.sh
    bash /tmp/inner.sh /src /out'
else
  # WSL sees D:\... as /mnt/d/...
  WREPO=$(wsl -d Ubuntu -- wslpath -a "$(cygpath -w "$REPO")" | tr -d '\r\0')
  wsl -d Ubuntu -u root -- bash -c "tr -d '\015' < '$WREPO/Benchmarking/tools/our_vpn_pc_inner.sh' > /tmp/inner.sh && bash /tmp/inner.sh '$WREPO' '$WREPO/Benchmarking/tools'"
fi
echo "-> $HERE/our_vpn_pc_handshake.csv, $HERE/our_vpn_pc_wire.csv"
