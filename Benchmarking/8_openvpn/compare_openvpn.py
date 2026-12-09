#!/usr/bin/env python3
"""Aggregates the OpenVPN Docker runs and sets them against the ESP32's limits and our VPN.

OpenVPN is compared only with the ESP32 (flash, heap, compiler) and with our VPN, not with the other
existing VPNs: the point is why OpenVPN does not run on a constrained device, factor by factor.

Reads   results/<mode>/<mode>_run<N>.csv / _pcap.csv / _memory.csv, results/footprint.csv,
        esp32_compile_attempt/results_overview.csv (ESP32 compiler, arduino-esp32 3.3.12),
        our VPN's reference numbers (../tools/our_vpn_reference.py: test 4 on the ESP32 + firmware sizes)
Writes  results/kpi_summary.csv  and  results/comparison.md
Each KPI = mean over runs of the per-run value (median for times), +- 95 % CI (Student t).
"""
import csv
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
COMPILE = HERE / "esp32_compile_attempt" / "results_overview.csv"
sys.path.insert(0, str(HERE.parent / "tools"))
from our_vpn_reference import reference, table_bytes  # noqa: E402
MODES = ["classical", "hybrid_mlkem768", "pq_mlkem768", "pq_mlkem512", "full_pq"]
LABEL = {"classical": "X25519 / Ed25519", "hybrid_mlkem768": "X25519+ML-KEM-768 / Ed25519",
         "pq_mlkem768": "ML-KEM-768 / Ed25519", "pq_mlkem512": "ML-KEM-512 / Ed25519",
         "full_pq": "ML-KEM-512 / ML-DSA-44"}
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262}
ESP32_APP_PARTITION = 1_310_720
PING_IP_BYTES = 84            # 56 B ping payload + 8 ICMP + 20 IP


def mean_ci(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return None, None, 0
    m = statistics.mean(vals)
    if len(vals) < 2:
        return m, None, 1
    return m, T95.get(len(vals) - 1, 1.96) * statistics.stdev(vals) / len(vals) ** 0.5, len(vals)


def read_bench(path):
    d = {}
    if path.exists():
        with open(path, encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                d[row["metric"]] = row
    return d


def num(row, col):
    try:
        return float(row[col])
    except (KeyError, TypeError, ValueError):
        return None


def runs_of(mode):
    return sorted(int(p.stem.rsplit("_run", 1)[1]) for p in (RES / mode).glob(f"{mode}_run*.pcap"))


def memory(mode, run):
    p, out = RES / mode / f"{mode}_run{run}_memory.csv", {}
    if p.exists():
        with open(p, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                out[(r["side"], r["phase"])] = r
    return out


KPIS = [
    ("handshake", "Handshake on the wire (pcap), median", "P", "handshake_on_wire_time", "median", "ms"),
    ("handshake", "  first client packet -> first server TLS packet, median", "P", "tls_until_first_reply_time", "median", "ms"),
    ("handshake", "openvpn start -> 'Initialization Sequence Completed', median", "O", "openvpn_connect_time", "median", "ms"),
    ("handshake", "openvpn start -> tunnel up, p95", "O", "openvpn_connect_time", "p95", "ms"),
    ("handshake", "Failed connections (of 100)", "O", "handshake_failures", "mean", "count"),
    ("bytes", "Handshake packets (control + ACK)", "P", "handshake_messages", "mean", "count"),
    ("bytes", "  control packets from client", "P", "control_packets_client", "mean", "count"),
    ("bytes", "  control packets from server", "P", "control_packets_server", "mean", "count"),
    ("bytes", "  ACK-only packets", "P", "ack_packets", "mean", "count"),
    ("bytes", "Handshake bytes on the link (IP packets)", "P", "handshake_ip_bytes", "mean", "B"),
    ("bytes", "  sent by the client", "P", "client_ip_bytes", "mean", "B"),
    ("bytes", "  sent by the server", "P", "server_ip_bytes", "mean", "B"),
    ("bytes", "Largest single handshake packet", "P", "largest_message_ip_bytes", "mean", "B"),
    ("bytes", "IP fragments in the whole capture", "P", "ip_fragments", "mean", "count"),
    ("bytes", "Data packet on the link for an 84 B ping", "P", "data_packet_ip_bytes", "mean", "B"),
    ("rtt", "Ping round trip, no tunnel, median", "O", "ping_rtt_plain", "median", "ms"),
    ("rtt", "Ping round trip, through the tunnel, median", "O", "ping_rtt_tunnel", "median", "ms"),
    ("memory", "openvpn client, resident memory (RSS), tunnel up, median", "O", "client_rss_tunnel_up", "median", "kB"),
    ("memory", "openvpn client, private memory (RssAnon), tunnel up, median", "O", "client_rssanon_tunnel_up", "median", "kB"),
]


def collect():
    rows = []
    for mode in MODES:
        runs = runs_of(mode)
        if not runs:
            continue
        per = {r: {"O": read_bench(RES / mode / f"{mode}_run{r}.csv"),
                   "P": read_bench(RES / mode / f"{mode}_run{r}_pcap.csv"),
                   "M": memory(mode, r)} for r in runs}
        for grp, text, src, metric, col, unit in KPIS:
            vals = [num(per[r][src].get(metric, {}), col) for r in runs]
            if unit == "kB":
                vals, unit2 = [v * 1024 if v is not None else None for v in vals], "bytes"
            else:
                unit2 = unit
            m, ci, n = mean_ci(vals)
            rows.append((grp, text, mode, m, ci, n, unit2))
        vals = []
        for r in runs:
            a = num(per[r]["O"].get("ping_rtt_tunnel", {}), "median")
            b = num(per[r]["O"].get("ping_rtt_plain", {}), "median")
            vals.append(a - b if a is not None and b is not None else None)
        rows.append(("rtt", "Added delay through the tunnel (paired), median", mode, *mean_ci(vals), "ms"))
        vals = [num(per[r]["P"].get("data_packet_ip_bytes", {}), "mean") for r in runs]
        vals = [v - PING_IP_BYTES if v is not None else None for v in vals]
        rows.append(("bytes", "Data-channel overhead per packet", mode, *mean_ci(vals), "B"))
        for phase, ptxt in (("idle_started", "idle, server started"), ("after_cycles", "after 100 connections")):
            for key, ktxt in (("VmRSS_kB", "resident memory (RSS)"), ("RssAnon_kB", "private memory (RssAnon)")):
                vals = [num(per[r]["M"].get(("server", phase), {}), key) for r in runs]
                vals = [v * 1024 if v is not None else None for v in vals]
                rows.append(("memory", f"openvpn server, {ktxt}, {ptxt}", mode, *mean_ci(vals), "bytes"))
    return rows


def compile_overview():
    """{backend: row} from the ESP32 compile attempt (core 3.3.12)."""
    if not COMPILE.exists():
        return {}
    with open(COMPILE, encoding="utf-8") as fh:
        return {r["backend"]: r for r in csv.DictReader(fh)}


def pc_time(ref, build):
    m, ci = ref[f"our_vpn_{build}_pc_handshake_ms"], ref[f"our_vpn_{build}_pc_handshake_ci"]
    return "n/a" if m is None else f"{m:.2f}" + (f" ± {ci:.2f}" if ci else "") + " ms"


def fmt(v, unit, ci=None):
    if v is None:
        return "n/a"
    if unit in ("bytes", "B"):
        return f"{v:,.0f}" + (f" ± {ci:,.0f}" if ci is not None else "")
    if unit == "count":
        return (f"{v:.1f}".rstrip("0").rstrip(".")) + (f" ± {ci:.1f}" if ci else "")
    return f"{v:.2f}" + (f" ± {ci:.2f}" if ci is not None else "")


def main():
    rows = collect()
    with open(RES / "kpi_summary.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["group", "kpi", "mode", "mean", "ci95", "runs", "unit"])
        for g, k, mode, m, ci, n, u in rows:
            w.writerow([g, k.strip(), mode, "" if m is None else f"{m:.4f}", "" if ci is None else f"{ci:.4f}", n, u])

    present = [m for m in MODES if any(r[2] == m for r in rows)]
    table = {}
    for g, k, mode, m, ci, n, u in rows:
        table.setdefault((g, k, u), {})[mode] = (m, ci, n)

    fp = {}
    with open(RES / "footprint.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            fp[r["item"]] = int(float(r["bytes"]))
    ref = reference()
    ours_c, ours_q = ref["our_vpn_classical_firmware_compiled"], ref["our_vpn_pqc_firmware_compiled"]

    L = ["# OpenVPN 2.7.10 in Docker: results (test 8)", "",
         "Generated by `compare_openvpn.py`. Values are the mean over runs ± 95 % CI (Student t); "
         "n = runs per mode (100 connections each). Key exchange / certificate per mode. "
         "OpenVPN is set against the ESP32's limits and our VPN only, not against the other existing VPNs.", "",
         "## 1. Per mode", "",
         "| KPI | " + " | ".join(LABEL[m] for m in present) + " | unit |",
         "|---|" + "---|" * len(present) + "---|"]
    for (g, k, u), vals in table.items():
        L.append(f"| {k} | " + " | ".join(fmt(vals[m][0], u, vals[m][1]) if m in vals else "n/a"
                                         for m in present) + f" | {u} |")

    binary = fp.get("openvpn_binary", 0)
    libcrypto = fp.get("lib:libcrypto.so.3", 0)
    libssl = fp.get("lib:libssl.so.3", 0)
    others = sum(v for k, v in fp.items() if k.startswith("lib:") and k not in ("lib:libcrypto.so.3", "lib:libssl.so.3"))
    with_ossl = binary + libssl + libcrypto
    L += ["", "## 2. Code size vs the ESP32 flash", "",
          f"ESP32 app partition (default): **{ESP32_APP_PARTITION:,} B** for the whole program. "
          "OpenVPN sizes are x86-64 Alpine binaries (Xtensa code would differ, but the order of magnitude "
          "is what matters here).", "",
          "| What | Bytes | % of ESP32 app partition |", "|---|---|---|"]
    for name, b in (("openvpn binary alone", binary),
                    ("+ OpenSSL libssl + libcrypto (TLS 1.3, ML-KEM, ML-DSA)", with_ossl),
                    ("+ the other libraries it links (LZO, LZ4, pkcs11-helper, libnl, libcap-ng)", with_ossl + others),
                    ("+ musl libc", with_ossl + others + fp.get("musl_libc", 0))):
        L.append(f"| {name} | {b:,} | {100 * b / ESP32_APP_PARTITION:.0f} % |")
    for name, b in (("**Our VPN, classical: whole ESP32 firmware** (Wi-Fi, TCP/IP, VPN, benchmark code)", ours_c),
                    ("**Our VPN, post-quantum: whole ESP32 firmware** (+ ML-KEM-512, ML-DSA-44)", ours_q)):
        if b:
            L.append(f"| {name} | {b:,} | {100 * b / ESP32_APP_PARTITION:.0f} % |")

    heap_total = ref["esp32_heap_total"]
    ours_peak = ref["our_vpn_classical_heap_peak"]
    L += ["", "## 3. Memory vs the ESP32 heap", "",
          f"ESP32 heap in total (arduino-esp32 3.3.12, measured in test 4): **{heap_total:,.0f} B**. "
          f"Our classical VPN's whole program peaks at **{ours_peak:,.0f} B** of it (test 4)." if heap_total else "", "",
          "| | " + " | ".join(LABEL[m] for m in present) + " | × the ESP32's whole heap (largest) |",
          "|---|" + "---|" * len(present) + "---|"]
    worst_anon = None
    for key in ("openvpn client, private memory (RssAnon), tunnel up, median",
                "openvpn client, resident memory (RSS), tunnel up, median",
                "openvpn server, private memory (RssAnon), after 100 connections"):
        vals = table.get(("memory", key, "bytes"), {})
        worst = max((v[0] for v in vals.values() if v[0]), default=None)
        if key.startswith("openvpn client, private"):
            worst_anon = worst
        L.append(f"| {key} | " + " | ".join(fmt(vals[m][0], "bytes") if m in vals else "n/a" for m in present)
                 + (f" | {worst / heap_total:.1f}× |" if worst and heap_total else " | |"))

    hb = table.get(("bytes", "Handshake bytes on the link (IP packets)", "B"), {})
    hm = table.get(("bytes", "Handshake packets (control + ACK)", "count"), {})
    ht = table.get(("handshake", "Handshake on the wire (pcap), median", "ms"), {})
    L += ["", "## 4. Handshake next to our VPN", "",
          "| | Handshake bytes | Packets / messages | Handshake time on the same PC (median) | Post-quantum key exchange | "
          "Post-quantum authentication |",
          "|---|---|---|---|---|---|"]
    for m in present:
        if m in hb:
            t = fmt(ht[m][0], "ms", ht[m][1]) + " ms" if m in ht else "n/a"
            L.append(f"| OpenVPN, {LABEL[m]} (IP packets, measured) | {hb[m][0]:,.0f} | {hm[m][0]:.0f} | {t} | "
                     f"{'no' if m == 'classical' else 'yes'} | {'yes (ML-DSA-44)' if m == 'full_pq' else 'no'} |")
    for build, name, pq in (("classical", "classical", "no (X25519) | no (Ed25519)"),
                            ("pqc", "post-quantum", "yes (ML-KEM-512) | yes (ML-DSA-44)")):
        b, n, how = table_bytes(ref, build)
        L.append(f"| Our VPN, {name} ({how}) | {b:,.0f} | {n:.0f} | {pc_time(ref, build)} | {pq} |")
    ours_ip = bool(ref.get("our_vpn_classical_pc_ip_bytes"))
    L += ["", "OpenVPN's bytes include the IP and UDP headers of every packet, its reliability ACKs and the whole "
          "TLS 1.3 handshake with X.509 certificate chains; " + (
          "our VPN's are also every IP packet of its handshake (4 messages over TCP, plus the TCP connection set-up "
          "and ACKs), captured with tcpdump on the same PC (MTU 1,500, segmentation offloads off). " if ours_ip else
          "our VPN's are the TCP payload of its 4 messages (add 40 B per message for IP + TCP headers, plus the "
          "TCP connection set-up). ") + "With the same algorithms "
          "(ML-KEM-512 + ML-DSA-44) OpenVPN's handshake is several times larger than ours.", "",
          "**Handshake time is compared on the PC only.** OpenVPN cannot run on the ESP32, so it was timed between two "
          "Linux containers on this PC. Our VPN's time in this table was measured the same way, on the same PC: the real "
          "gateway code and a simulated ESP32 that speaks the ESP32's exact protocol, in Linux (WSL2 Ubuntu) on the same PC, 3 runs × 100 "
          "handshakes per build (`../tools/run_our_vpn_pc_handshake.sh`). Our VPN's ESP32 times from test 4 are NOT put "
          "next to OpenVPN's, because that would compare a 240 MHz microcontroller on Wi-Fi with an x86 PC. Differences: "
          "OpenVPN's time is taken from a packet capture (first to last handshake packet), so it leaves out the work "
          "before its first packet; ours runs from the client's TCP connect (including the TCP set-up and the client's "
          "first key generation) to the check of the final tag, so it is the longer measure. Our gateway is Python "
          "(crypto in C via ctypes) while OpenVPN is C, which works against us.", ""]

    co = compile_overview()
    L += ["## 5. Why OpenVPN does not run on a constrained device (and what our VPN does instead)", "",
          "| Factor | OpenVPN 2.7.10 | Our VPN on the same ESP32 |", "|---|---|---|"]
    if co:
        cells = "; ".join(f"{b}: **{r['pass1_compiled']} of {r['files']}** compile as they are, "
                          f"{r['pass2_compiled']} of {r['files']} with the {r['headers_missing']} missing headers faked "
                          f"({r['functions_missing']} functions still missing)" for b, r in co.items())
        L.append(f"| Builds with the ESP32 compiler (arduino-esp32 3.3.12, ESP-IDF 5.5.5) | {cells} "
                 "(`esp32_compile_attempt/`); the Arduino IDE stops at the first missing header | builds and runs (test 4) |")
    os_hdrs = sorted(set((co.get("mbedtls") or next(iter(co.values()), {})).get("missing_headers", "").split())) if co else []
    os_hdrs = [h for h in os_hdrs if not h.startswith("openssl/")]
    L += ["| Operating system it needs | a TUN device, netlink routing, `epoll`, `syslog`, `mmap`, process privileges; "
          "headers ESP-IDF does not have: " + (", ".join(f"`{h}`" for h in os_hdrs) or "see esp32_compile_attempt") +
          " | plain lwIP TCP sockets and ESP-IDF only; the tunnel is inside the program |"]
    if ours_q:
        L.append(f"| Code size | {with_ossl / 1e6:.2f} MB for openvpn + OpenSSL, {with_ossl / ESP32_APP_PARTITION:.1f}× the "
                 f"ESP32's app partition | whole firmware {ours_q / 1e6:.2f} MB post-quantum "
                 f"({100 * ours_q / ESP32_APP_PARTITION:.0f} % of the partition) |")
    if worst_anon and heap_total:
        L.append(f"| Memory | the client's private memory alone {worst_anon / 1e6:.1f} MB, {worst_anon / heap_total:.1f}× "
                 f"the ESP32's whole heap | whole program peak {ours_peak:,.0f} B "
                 f"({100 * ours_peak / heap_total:.0f} % of the heap, classical) |")
    L += ["| Post-quantum crypto library | OpenSSL 3.5 for ML-KEM and ML-DSA (the post-quantum modes of this test); "
          "ESP-IDF 5.5's mbedTLS 3.6 has neither | mlkem-native and mldsa-native compiled into the firmware |",
          f"| Handshake size with ML-KEM-512 + ML-DSA-44 | {hb['full_pq'][0]:,.0f} B in {hm['full_pq'][0]:.0f} packets "
          f"| {ref['our_vpn_pqc_handshake_bytes']:,} B in {ref['our_vpn_pqc_handshake_messages']} messages |"
          if 'full_pq' in hb else "", ""]
    (RES / "comparison.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"wrote {RES / 'comparison.md'} and {RES / 'kpi_summary.csv'}")


if __name__ == "__main__":
    main()
