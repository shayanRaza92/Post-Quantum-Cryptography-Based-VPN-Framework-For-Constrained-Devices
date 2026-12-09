#!/usr/bin/env python3
"""Our VPN's handshake time ON THE PC, so it can stand next to strongSwan (test 7) and OpenVPN (test 8),
which could only be timed on the PC (they do not run on the ESP32).

Why this exists: strongSwan's and OpenVPN's handshake times were measured between two Docker containers
on this PC (x86 CPU, no Wi-Fi). Our VPN's handshake times in test 4 were measured on the ESP32 over
Wi-Fi (240 MHz Xtensa CPU, radio). Putting those side by side would compare two computers, not two
protocols. So here our VPN is run the same way as the other two: in Linux (WSL2 Ubuntu) on the same PC.

What runs: test 4's gateway_benchmark.py, section L3 only: the REAL gateway code (classical:
Non_PQC_VPN/laptop_server, post-quantum: PQC_VPN/laptop_server, with the same mlkem-native /
mldsa-native C code the ESP32 uses) and a simulated ESP32 that speaks exactly the ESP32's protocol.
Each handshake is timed from the client's TCP connect to the check of the gateway's final
confirmation tag (both sides' crypto included), over the container's loopback.

Run it with run_our_vpn_pc_handshake.sh (Docker): 3 runs x 100 handshakes per build, like tests 7 and 8.
Inside the container:  python3 our_vpn_pc_handshake.py --vpn pqc --run 1 --runs 100 --out results.csv
"""
import argparse
import csv
import io
import os
import statistics
import sys
from contextlib import redirect_stdout
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--vpn", choices=("classical", "pqc"), required=True)
ap.add_argument("--run", type=int, required=True)
ap.add_argument("--runs", type=int, default=100, help="handshakes in this run")
ap.add_argument("--warmup", type=int, default=5, help="untimed handshakes first")
ap.add_argument("--bench", default="/work/Benchmarking/4_whole_vpn", help="folder of gateway_benchmark.py")
ap.add_argument("--out", required=True)
a = ap.parse_args()

sys.argv = ["gateway_benchmark.py", "--vpn", a.vpn]
sys.path.insert(0, a.bench)
with redirect_stdout(io.StringIO()):
    import gateway_benchmark as gb   # noqa: E402

bench = gb.Bench(1)
for _ in range(a.warmup):
    bench.client(0).close()
times = []
for _ in range(a.runs):
    c = bench.client(0)
    times.append(c.handshake_ms)
    c.close()
times.sort()
row = {"build": a.vpn, "run": a.run, "n": len(times), "median_ms": statistics.median(times),
       "mean_ms": statistics.mean(times), "p95_ms": times[int(0.95 * (len(times) - 1))],
       "min_ms": times[0], "max_ms": times[-1], "handshake_bytes_tcp_payload": gb.HANDSHAKE_BYTES,
       "python": sys.version.split()[0], "cpu_threads": os.cpu_count()}
new = not Path(a.out).exists()
with open(a.out, "a", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(row))
    if new:
        w.writeheader()
    w.writerow({k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in row.items()})
print(f"{a.vpn} run {a.run}: median {row['median_ms']:.2f} ms, p95 {row['p95_ms']:.2f} ms ({len(times)} handshakes)")
