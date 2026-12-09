#!/usr/bin/env python3
"""Our VPN's handshake ON THE WIRE, counted the way tests 7 (strongSwan) and 8 (OpenVPN) count theirs:
whole IP packets (IP + TCP headers included), packet count, largest packet.

Runs inside the container of run_our_vpn_pc_handshake.sh, with the loopback MTU set to 1,500 B and
segmentation offload off, so TCP cuts messages into packets of at most 1,500 B like Ethernet / Wi-Fi.

  python3 our_vpn_pc_wire.py run  --vpn pqc --n 100          # handshakes (tcpdump runs around it)
  python3 our_vpn_pc_wire.py parse --vpn pqc --pcap x.pcap --out wire.csv

One handshake = from the client's SYN to the packet that completes message 4 (verdict + server tag),
i.e. TCP set-up + the 4 messages + the ACKs in between; the closing FIN exchange is left out.
"""
import argparse
import csv
import io
import statistics
import struct
import sys
from contextlib import redirect_stdout
from pathlib import Path


def run(vpn, n, bench_dir):
    sys.argv = ["gateway_benchmark.py", "--vpn", vpn]
    sys.path.insert(0, bench_dir)
    with redirect_stdout(io.StringIO()):
        import gateway_benchmark as gb   # noqa: F401
    bench = gb.Bench(1)
    for _ in range(n):
        bench.client(0).close()
    print(bench.port)


def packets(pcap):
    data = Path(pcap).read_bytes()
    magic = struct.unpack("<I", data[:4])[0]
    end = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    link = struct.unpack(end + "I", data[20:24])[0]
    l2 = {1: 14, 113: 16, 276: 20}[link]
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _ = struct.unpack(end + "IIII", data[off:off + 16])
        frame = data[off + 16: off + 16 + incl]
        off += 16 + incl
        ip = frame[l2:]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 15) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        tcp = ip[ihl:]
        sport, dport = struct.unpack("!HH", tcp[:4])
        thl = (tcp[12] >> 4) * 4
        flags = tcp[13]
        yield {"src": (bytes(ip[12:16]), sport), "dst": (bytes(ip[16:20]), dport), "len": total,
               "payload": total - ihl - thl, "syn": bool(flags & 2), "fin": bool(flags & 1)}


def parse(vpn, pcap, out, msg_sizes):
    c_need = msg_sizes[0] + msg_sizes[2]
    s_need = msg_sizes[1] + msg_sizes[3]
    streams = {}
    for p in packets(pcap):
        if p["syn"] and p["payload"] == 0 and not streams.get((p["src"], p["dst"])) and \
                (p["dst"], p["src"]) not in streams:
            streams[(p["src"], p["dst"])] = {"pk": [], "c": 0, "s": 0, "done": False}
        key = (p["src"], p["dst"]) if (p["src"], p["dst"]) in streams else (p["dst"], p["src"])
        st = streams.get(key)
        if not st or st["done"] or p["fin"]:
            continue
        st["pk"].append(p)
        if p["src"] == key[0]:
            st["c"] += p["payload"]
        else:
            st["s"] += p["payload"]
        if st["c"] >= c_need and st["s"] >= s_need:
            st["done"] = True
    hs = [s for s in streams.values() if s["done"]]
    rows = [{"packets": len(s["pk"]), "ip_bytes": sum(p["len"] for p in s["pk"]),
             "client_ip_bytes": sum(p["len"] for p in s["pk"] if p["src"] == s["pk"][0]["src"]),
             "largest": max(p["len"] for p in s["pk"]),
             "data_packets": sum(1 for p in s["pk"] if p["payload"] > 0),
             "payload": sum(p["payload"] for p in s["pk"])} for s in hs]
    med = lambda k: statistics.median(r[k] for r in rows)
    row = {"build": vpn, "handshakes": len(rows), "packets": med("packets"), "data_packets": med("data_packets"),
           "ip_bytes": med("ip_bytes"), "client_ip_bytes": med("client_ip_bytes"),
           "server_ip_bytes": med("ip_bytes") - med("client_ip_bytes"), "largest_packet": med("largest"),
           "tcp_payload": med("payload"), "mtu": 1500}
    new = not Path(out).exists()
    with open(out, "a", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)
    print(f"{vpn}: {len(rows)} handshakes, {row['packets']} packets, {row['ip_bytes']} B on the link, "
          f"largest {row['largest_packet']} B, TCP payload {row['tcp_payload']} B")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("run", "parse"))
    ap.add_argument("--vpn", choices=("classical", "pqc"), required=True)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--bench", default="/work/Benchmarking/4_whole_vpn")
    ap.add_argument("--pcap")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.cmd == "run":
        run(a.vpn, a.n, a.bench)
    else:
        sizes = {"classical": (82, 128, 96, 40), "pqc": (850, 3220, 2452, 40)}[a.vpn]
        parse(a.vpn, a.pcap, a.out, sizes)
