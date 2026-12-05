#!/usr/bin/env python3
"""
Reads a tcpdump capture of the WireGuard port (taken on the laptop during an ESP32 run) and measures
each handshake from the packets themselves, so the result does not depend on the ESP32 library's timers.

For every handshake the capture shows:
  initiation (type 1, 148 B, ESP32 -> laptop)
  response   (type 2,  92 B, laptop -> ESP32)
  first data (type 4, ESP32 -> laptop, using the new session: proves the ESP32 finished the handshake)

  laptop_response_time    initiation -> response              (the laptop's work, Linux kernel WireGuard)
  esp32_confirm_time      response -> first data from ESP32   (Wi-Fi both ways + the ESP32's work on the response)
  handshake_on_wire_time  initiation -> first data            (the whole 1-round-trip handshake, minus making msg 1)
Also counts handshake bytes, repeated initiations (retries), cookie replies (type 3, the laptop under load).

Capture (on the laptop, before resetting the ESP32; stop with Ctrl+C after BENCHMARK COMPLETE):
    sudo tcpdump -i wlo1 -w results/wg/wg_run1.pcap udp port 51820
Analyze (from 6_wireguard):
    ../../.venv/bin/python analyze_handshake_pcap.py results/wg/wg_run1.pcap
Writes results/wg/wg_run1_pcap.csv in the same BENCH format as the ESP32 (id P1). Standard library only.
Note: esp32_confirm_time includes up to WG_PROBE_INTERVAL_MS (10 ms) waiting for the ESP32's next
probe, unless the library sends its own keep-alive at once.
"""
import argparse
import statistics
import struct
import sys
from pathlib import Path

WG_PORT_DEFAULT = 51820
UDP_IP_HEADERS = 28   # IPv4 (20) + UDP (8), for "bytes on the air" figures


def read_pcap(path):
    """Yields (timestamp_s, ip_packet_bytes) from a classic pcap file."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        sys.exit(f"{path}: too short to be a pcap file")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    elif magic == b"\x0a\x0d\x0d\x0a":
        sys.exit("This is pcapng. Re-capture with tcpdump -w (classic pcap), or convert: editcap -F pcap in.pcapng out.pcap")
    else:
        sys.exit(f"{path}: not a pcap file")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(end + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(end + "IIII", data[off:off + 16])
        off += 16
        frame = data[off:off + incl]
        off += incl
        ts = sec + frac / (1e9 if nano else 1e6)
        ip = link_to_ip(linktype, frame)
        if ip is not None:
            yield ts, ip


def link_to_ip(linktype, f):
    if linktype == 1:                      # Ethernet
        eth_type, p = struct.unpack(">H", f[12:14])[0], 14
        while eth_type == 0x8100 and len(f) >= p + 4:   # VLAN tags
            eth_type, p = struct.unpack(">H", f[p + 2:p + 4])[0], p + 4
        return f[p:] if eth_type == 0x0800 else None
    if linktype == 113:                    # Linux cooked (tcpdump -i any)
        return f[16:] if struct.unpack(">H", f[14:16])[0] == 0x0800 else None
    if linktype == 276:                    # Linux cooked v2
        return f[20:] if struct.unpack(">H", f[0:2])[0] == 0x0800 else None
    if linktype in (12, 101, 228):         # raw IPv4
        return f
    return None


def udp_packets(path, port):
    for ts, ip in read_pcap(path):
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
            continue
        ihl = (ip[0] & 0x0F) * 4
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        sport, dport, ulen = struct.unpack(">HHH", ip[ihl:ihl + 6])
        payload = ip[ihl + 8:ihl + ulen]
        if port in (sport, dport) and len(payload) >= 4:
            yield ts, src, dst, payload


def stats_line(pid, name, vals, unit):
    if not vals:
        return f"{pid},{name},0,0,0,0,0,0,0,{unit}"
    v = sorted(vals)
    n = len(v)

    def pct(p):
        r = p / 100 * (n - 1)
        lo = int(r)
        hi = min(lo + 1, n - 1)
        return v[lo] + (v[hi] - v[lo]) * (r - lo)
    sd = statistics.stdev(v) if n > 1 else 0
    return f"{pid},{name},{n},{statistics.mean(v):.4f},{pct(50):.4f},{pct(95):.4f},{sd:.4f},{v[0]:.4f},{v[-1]:.4f},{unit}"


def value_line(pid, name, x, unit):
    return f"{pid},{name},1,{x:.4f},{x:.4f},{x:.4f},0,{x:.4f},{x:.4f},{unit}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int, default=WG_PORT_DEFAULT)
    ap.add_argument("--out", help="output CSV (default: next to the pcap, <name>_pcap.csv)")
    a = ap.parse_args()

    inits = {}           # initiator's sender index -> (ts, src)
    responses = {}       # responder's sender index -> (ts, initiation ts)
    done = []            # (laptop_ms, esp_ms, total_ms)
    sizes = {1: [], 2: [], 3: [], 4: []}
    n_init = n_resp = n_cookie = 0
    esp_ip = None
    data_from_esp = data_to_esp = 0

    for ts, src, dst, p in udp_packets(a.pcap, a.port):
        mtype = p[0]
        if mtype not in sizes:
            continue
        sizes[mtype].append(len(p))
        if mtype == 1:
            n_init += 1
            esp_ip = esp_ip or src
            sender = struct.unpack_from("<I", p, 4)[0]
            inits[sender] = (ts, src)
        elif mtype == 2:
            n_resp += 1
            sender, receiver = struct.unpack_from("<II", p, 4)
            if receiver in inits:
                responses[sender] = (ts, inits.pop(receiver)[0])
        elif mtype == 3:
            n_cookie += 1
        elif mtype == 4:
            if src == esp_ip:
                data_from_esp += 1
            else:
                data_to_esp += 1
            receiver = struct.unpack_from("<I", p, 4)[0]
            if src == esp_ip and receiver in responses:
                t_resp, t_init = responses.pop(receiver)
                done.append(((t_resp - t_init) * 1000, (ts - t_resp) * 1000, (ts - t_init) * 1000))

    if n_init == 0:
        sys.exit("No WireGuard initiations in the capture. Wrong interface or port? (tcpdump -i <wifi> udp port 51820)")
    init_b = statistics.median(sizes[1])
    resp_b = statistics.median(sizes[2]) if sizes[2] else 0
    rows = ["id,metric,n,mean,median,p95,std,min,max,unit",
            value_line("P1", "initiations_seen", n_init, "count"),
            value_line("P1", "responses_seen", n_resp, "count"),
            value_line("P1", "handshakes_completed", len(done), "count"),
            value_line("P1", "initiations_without_completed_handshake", n_init - len(done), "count"),
            value_line("P1", "cookie_replies", n_cookie, "count"),
            stats_line("P1", "laptop_response_time", [d[0] for d in done], "ms"),
            stats_line("P1", "esp32_confirm_time", [d[1] for d in done], "ms"),
            stats_line("P1", "handshake_on_wire_time", [d[2] for d in done], "ms"),
            value_line("P1", "initiation_bytes", init_b, "bytes"),
            value_line("P1", "response_bytes", resp_b, "bytes"),
            value_line("P1", "handshake_bytes_on_wire", init_b + resp_b, "bytes"),
            value_line("P1", "handshake_bytes_with_ip_udp_headers", init_b + resp_b + 2 * UDP_IP_HEADERS, "bytes"),
            value_line("P1", "data_packets_from_esp32", data_from_esp, "count"),
            value_line("P1", "data_packets_to_esp32", data_to_esp, "count")]
    out = Path(a.out) if a.out else Path(a.pcap).with_name(Path(a.pcap).stem + "_pcap.csv")
    if out.exists():
        sys.exit(f"{out} already exists: delete it or pass --out")
    out.write_text("\n".join(rows) + "\n")
    print(f"ESP32 address: {esp_ip}")
    print(f"Handshakes: {n_init} initiations, {n_resp} responses, {len(done)} completed, {n_cookie} cookie replies")
    if done:
        for i, label in enumerate(("laptop response", "ESP32 confirm  ", "whole on wire  ")):
            v = [d[i] for d in done]
            print(f"  {label}: median {statistics.median(v):8.2f} ms   max {max(v):8.2f} ms")
    print(f"Handshake bytes (UDP payload): {init_b:.0f} + {resp_b:.0f} = {init_b + resp_b:.0f} B")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
