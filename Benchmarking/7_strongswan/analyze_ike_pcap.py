#!/usr/bin/env python3
"""IKEv2 handshake metrics from a tcpdump pcap (strongSwan test 7).

One IKE SA = everything that shares the initiator SPI. For each SA:
  handshake_on_wire_time  first IKE_SA_INIT request -> last IKE_AUTH response
  init_response_time      IKE_SA_INIT request -> response (responder does its
                          KE keygen/encaps here; ML-KEM sits in this exchange
                          for the pure-PQ mode)
  intermediate_time       IKE_INTERMEDIATE exchange (RFC 9242/9370 hybrid KE)
  bytes / messages        per exchange and total, counted as IP packet length
                          (what goes over the link) and as IKE message length
  ip_fragments            IPv4 fragments seen (packets with MF or offset > 0)
  teardown bytes          INFORMATIONAL (delete) exchange

Writes <pcap>_pcap.csv (BENCH format, id P_<mode>) and <pcap>_handshakes.csv.
Usage: python analyze_ike_pcap.py results/classical/classical_run1.pcap [...]
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "6_wireguard"))
from analyze_handshake_pcap import read_pcap, stats_line, value_line  # noqa: E402

EXCH = {34: "IKE_SA_INIT", 35: "IKE_AUTH", 36: "CREATE_CHILD_SA",
        37: "INFORMATIONAL", 43: "IKE_INTERMEDIATE"}
SHORT = {34: "init", 35: "auth", 43: "intermediate", 37: "informational", 36: "create_child"}


def ike_messages(path):
    """Yields (ts, ip_len, ike_len, spi_i, exch, is_response, msg_id) and counts fragments/ESP."""
    counters = {"ip_fragments": 0, "esp_packets": 0, "esp_bytes": 0}
    out = []
    for ts, ip in read_pcap(path):
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total_len = struct.unpack(">H", ip[2:4])[0]
        flags_off = struct.unpack(">H", ip[6:8])[0]
        if flags_off & 0x2000 or flags_off & 0x1FFF:
            counters["ip_fragments"] += 1
            if flags_off & 0x1FFF:          # non-first fragment: no UDP header
                continue
        if ip[9] == 50:
            counters["esp_packets"] += 1
            counters["esp_bytes"] += total_len
            continue
        if ip[9] != 17:
            continue
        sport, dport, ulen = struct.unpack(">HHH", ip[ihl:ihl + 6])
        p = ip[ihl + 8:ihl + ulen]
        if 4500 in (sport, dport):
            if p[:4] != b"\x00\x00\x00\x00":     # ESP-in-UDP
                counters["esp_packets"] += 1
                counters["esp_bytes"] += total_len
                continue
            p = p[4:]                             # strip non-ESP marker
        elif 500 not in (sport, dport):
            continue
        if len(p) < 28:
            continue
        spi_i = p[0:8].hex()
        exch, flags = p[18], p[19]
        msg_id, ike_len = struct.unpack(">II", p[20:28])
        out.append((ts, total_len, ike_len, spi_i, exch, bool(flags & 0x20), msg_id))
    return out, counters


def analyze(pcap):
    pcap = Path(pcap)
    mode = pcap.stem.rsplit("_run", 1)[0]
    msgs, counters = ike_messages(pcap)
    sas = {}
    for m in msgs:
        sas.setdefault(m[3], []).append(m)

    rows = []
    for spi, ms in sas.items():
        ms.sort()
        init_req = [m for m in ms if m[4] == 34 and not m[5]]
        init_rsp = [m for m in ms if m[4] == 34 and m[5]]
        auth_rsp = [m for m in ms if m[4] == 35 and m[5]]
        if not init_req or not init_rsp or not auth_rsp:
            continue                                   # incomplete SA (capture edge)
        t0, t_end = init_req[0][0], auth_rsp[-1][0]
        hs = [m for m in ms if m[0] <= t_end and m[4] in (34, 35, 43)]
        inter = [m for m in hs if m[4] == 43]
        info = [m for m in ms if m[4] == 37]
        r = {
            "spi_i": spi,
            "handshake_on_wire_ms": (t_end - t0) * 1000,
            "init_response_ms": (init_rsp[0][0] - init_req[0][0]) * 1000,
            "intermediate_ms": ((max(m[0] for m in inter) - min(m[0] for m in inter)) * 1000
                                if inter else 0.0),
            "handshake_messages": len(hs),
            "handshake_ip_bytes": sum(m[1] for m in hs),
            "handshake_ike_bytes": sum(m[2] for m in hs),
            "teardown_messages": len(info),
            "teardown_ip_bytes": sum(m[1] for m in info),
            "largest_message_ip_bytes": max(m[1] for m in hs),
        }
        for code, name in SHORT.items():
            sel = [m for m in hs if m[4] == code]
            if code in (34, 35, 43):
                r[f"{name}_messages"] = len(sel)
                r[f"{name}_ip_bytes"] = sum(m[1] for m in sel)
        rows.append(r)

    if not rows:
        sys.exit(f"{pcap}: no complete IKE handshakes found")
    hdr = list(rows[0].keys())
    with open(pcap.with_name(pcap.stem + "_handshakes.csv"), "w", encoding="utf-8") as fh:
        fh.write(",".join(hdr) + "\n")
        for r in rows:
            fh.write(",".join(f"{r[k]:.4f}" if isinstance(r[k], float) else str(r[k])
                              for k in hdr) + "\n")

    pid = f"P_{mode}"
    lines = ["id,metric,n,mean,median,p95,std,min,max,unit"]
    for k, unit in (("handshake_on_wire_ms", "ms"), ("init_response_ms", "ms"),
                    ("intermediate_ms", "ms"), ("handshake_messages", "count"),
                    ("handshake_ip_bytes", "B"), ("handshake_ike_bytes", "B"),
                    ("init_ip_bytes", "B"), ("intermediate_ip_bytes", "B"), ("auth_ip_bytes", "B"),
                    ("largest_message_ip_bytes", "B"), ("teardown_ip_bytes", "B")):
        name = k.replace("_ms", "_time") if unit == "ms" else k
        lines.append(stats_line(pid, name, [r[k] for r in rows], unit))
    lines.append(value_line(pid, "complete_handshakes", len(rows), "count"))
    for k, v in counters.items():
        lines.append(value_line(pid, k, v, "count" if "bytes" not in k else "B"))
    out = pcap.with_name(pcap.stem + "_pcap.csv")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    hs = [r["handshake_on_wire_ms"] for r in rows]
    print(f"{pcap.name}: {len(rows)} handshakes, on-wire median "
          f"{sorted(hs)[len(hs)//2]:.2f} ms, {rows[0]['handshake_messages']} msgs, "
          f"{rows[0]['handshake_ip_bytes']} B, fragments {counters['ip_fragments']} -> {out.name}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for p in sys.argv[1:]:
        analyze(p)
