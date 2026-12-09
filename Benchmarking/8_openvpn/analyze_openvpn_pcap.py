#!/usr/bin/env python3
"""OpenVPN handshake metrics from a tcpdump pcap (test 8).

OpenVPN over UDP: the first payload byte is (opcode << 3) | key_id.
  control: 1 HARD_RESET_CLIENT_V1, 2 HARD_RESET_SERVER_V1, 3 SOFT_RESET_V1,
           4 CONTROL_V1 (TLS records, PUSH_REQUEST/REPLY), 7 HARD_RESET_CLIENT_V2,
           8 HARD_RESET_SERVER_V2, 10 HARD_RESET_CLIENT_V3, 11 CONTROL_WKC_V1
  ack:     5 ACK_V1
  data:    6 DATA_V1, 9 DATA_V2
The client uses a new UDP port for every connection (`nobind`), so one
connection = one client port. For each connection:
  handshake_on_wire_time   first HARD_RESET_CLIENT -> last control/ack packet before
                           the first data packet (TLS 1.3 + PUSH_REQUEST/PUSH_REPLY)
  tls_until_first_reply    first client packet -> first server CONTROL_V1 (ServerHello flight)
  handshake_messages/bytes control + ack packets in that window (IP length)
  control_packets_client / _server, ack_packets
  largest_message_ip_bytes, ip_fragments (whole capture)
  data_packet_ip_bytes     median size of data packets (mostly the 84-byte pings),
                           so data overhead per packet = this - 84

Writes <pcap>_pcap.csv (BENCH format, id P_<mode>) and <pcap>_handshakes.csv.
Usage: python analyze_openvpn_pcap.py results/classical/classical_run1.pcap [...]
"""
import statistics
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "6_wireguard"))
from analyze_handshake_pcap import read_pcap, stats_line, value_line  # noqa: E402

PORT = 1194
CONTROL = {1, 2, 3, 4, 7, 8, 10, 11}
ACK = {5}
DATA = {6, 9}
RESET_CLIENT = {1, 7, 10}


def packets(path):
    """(ts, ip_len, client_port, from_client, opcode) per OpenVPN packet; counts fragments."""
    out, frags = [], 0
    for ts, ip in read_pcap(path):
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        fo = struct.unpack(">H", ip[6:8])[0]
        if fo & 0x2000 or fo & 0x1FFF:
            frags += 1
            if fo & 0x1FFF:
                continue
        if ip[9] != 17:
            continue
        sport, dport = struct.unpack(">HH", ip[ihl:ihl + 4])
        if PORT not in (sport, dport):
            continue
        payload = ip[ihl + 8:]
        if not payload:
            continue
        from_client = dport == PORT
        cport = sport if from_client else dport
        out.append((ts, total, cport, from_client, payload[0] >> 3))
    return out, frags


def analyze(pcap):
    pcap = Path(pcap)
    mode = pcap.stem.rsplit("_run", 1)[0]
    pkts, frags = packets(pcap)
    flows = {}
    for p in pkts:
        flows.setdefault(p[2], []).append(p)

    rows, data_sizes = [], []
    for port, ps in flows.items():
        ps.sort()
        starts = [p for p in ps if p[3] and p[4] in RESET_CLIENT]
        data = [p for p in ps if p[4] in DATA]
        data_sizes += [p[1] for p in data]
        if not starts or not data:
            continue                                   # incomplete connection (capture edge)
        t0, t_data = starts[0][0], data[0][0]
        hs = [p for p in ps if t0 <= p[0] < t_data and p[4] in CONTROL | ACK]
        if not hs:
            continue
        srv_ctrl = [p for p in hs if not p[3] and p[4] == 4]
        rows.append({
            "client_port": port,
            "handshake_on_wire_ms": (hs[-1][0] - t0) * 1000,
            "tls_until_first_reply_ms": ((srv_ctrl[0][0] - t0) * 1000) if srv_ctrl else 0.0,
            "handshake_messages": len(hs),
            "handshake_ip_bytes": sum(p[1] for p in hs),
            "control_packets_client": sum(1 for p in hs if p[3] and p[4] in CONTROL),
            "control_packets_server": sum(1 for p in hs if not p[3] and p[4] in CONTROL),
            "ack_packets": sum(1 for p in hs if p[4] in ACK),
            "client_ip_bytes": sum(p[1] for p in hs if p[3]),
            "server_ip_bytes": sum(p[1] for p in hs if not p[3]),
            "largest_message_ip_bytes": max(p[1] for p in hs),
        })
    if not rows:
        sys.exit(f"{pcap}: no complete OpenVPN connections found")

    hdr = list(rows[0].keys())
    with open(pcap.with_name(pcap.stem + "_handshakes.csv"), "w", encoding="utf-8") as fh:
        fh.write(",".join(hdr) + "\n")
        for r in rows:
            fh.write(",".join(f"{r[k]:.4f}" if isinstance(r[k], float) else str(r[k]) for k in hdr) + "\n")

    pid = f"P_{mode}"
    lines = ["id,metric,n,mean,median,p95,std,min,max,unit"]
    for k, unit in (("handshake_on_wire_ms", "ms"), ("tls_until_first_reply_ms", "ms"),
                    ("handshake_messages", "count"), ("handshake_ip_bytes", "B"),
                    ("control_packets_client", "count"), ("control_packets_server", "count"),
                    ("ack_packets", "count"), ("client_ip_bytes", "B"), ("server_ip_bytes", "B"),
                    ("largest_message_ip_bytes", "B")):
        name = k.replace("_ms", "_time") if unit == "ms" else k
        lines.append(stats_line(pid, name, [r[k] for r in rows], unit))
    lines.append(value_line(pid, "complete_handshakes", len(rows), "count"))
    lines.append(value_line(pid, "ip_fragments", frags, "count"))
    if data_sizes:
        lines.append(value_line(pid, "data_packet_ip_bytes", statistics.median(data_sizes), "B"))
    out = pcap.with_name(pcap.stem + "_pcap.csv")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    hs = sorted(r["handshake_on_wire_ms"] for r in rows)
    print(f"{pcap.name}: {len(rows)} connections, on-wire median {hs[len(hs) // 2]:.2f} ms, "
          f"{rows[0]['handshake_messages']} pkts, {rows[0]['handshake_ip_bytes']} B, "
          f"largest {rows[0]['largest_message_ip_bytes']} B, fragments {frags} -> {out.name}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for p in sys.argv[1:]:
        analyze(p)
