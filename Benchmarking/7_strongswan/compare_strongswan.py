#!/usr/bin/env python3
"""Aggregates the strongSwan Docker runs and sets them against the ESP32 and our VPN.

Reads   results/<mode>/<mode>_run<N>.csv            (bench_loop.py BENCH lines)
        results/<mode>/<mode>_run<N>_pcap.csv       (analyze_ike_pcap.py)
        results/<mode>/<mode>_run<N>_memory.csv     (/proc/<charon>/status)
        results/footprint.csv                       (bytes on disk)
        ../tools/our_vpn_reference.py               (ESP32 limits + our VPN, test 4)
        esp32_compile_attempt/results*.csv          (strongSwan vs the ESP32 compiler)
Writes  results/kpi_summary.csv  and  results/comparison.md

Each KPI = mean over runs of the per-run value (median for times), +- 95 % CI
(Student t), like test 6. strongSwan is compared with the ESP32's limits and with our VPN only,
not with the other existing VPNs.
"""
import csv
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
COMPILE = HERE / "esp32_compile_attempt"
sys.path.insert(0, str(HERE.parent / "tools"))
from our_vpn_reference import reference, table_bytes  # noqa: E402
MODES = ["classical", "hybrid_mlkem512", "hybrid_mlkem768", "pq_mlkem768"]
LABEL = {"classical": "X25519 (classical)",
         "hybrid_mlkem512": "X25519 + ML-KEM-512",
         "hybrid_mlkem768": "X25519 + ML-KEM-768",
         "pq_mlkem768": "ML-KEM-768 only"}
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262}
ESP32_APP_PARTITION = 1_310_720          # default "app0" partition (bytes)


def mean_ci(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return None, None, 0
    m = statistics.mean(vals)
    if len(vals) < 2:
        return m, None, len(vals)
    return m, T95.get(len(vals) - 1, 1.96) * statistics.stdev(vals) / len(vals) ** 0.5, len(vals)


def read_bench(path):
    d = {}
    if not path.exists():
        return d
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
    p = RES / mode / f"{mode}_run{run}_memory.csv"
    out = {}
    if p.exists():
        with open(p, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                out[(r["side"], r["phase"])] = r
    return out


# (group, kpi text, source, metric, column, unit)
KPIS = [
    ("handshake", "IKE handshake on the wire (pcap), median", "P", "handshake_on_wire_time", "median", "ms"),
    ("handshake", "  IKE_SA_INIT reply time (gateway KE work), median", "P", "init_response_time", "median", "ms"),
    ("handshake", "  IKE_INTERMEDIATE exchange (ML-KEM), median", "P", "intermediate_time", "median", "ms"),
    ("handshake", "swanctl --initiate until SA up (incl. VICI), median", "S", "ike_initiate_time", "median", "ms"),
    ("handshake", "swanctl --initiate, p95", "S", "ike_initiate_time", "p95", "ms"),
    ("handshake", "Failed handshakes (of 100)", "S", "handshake_failures", "mean", "count"),
    ("bytes", "Handshake messages", "P", "handshake_messages", "mean", "count"),
    ("bytes", "Handshake bytes on the link (IP packets)", "P", "handshake_ip_bytes", "mean", "B"),
    ("bytes", "  IKE_SA_INIT bytes", "P", "init_ip_bytes", "mean", "B"),
    ("bytes", "  IKE_INTERMEDIATE bytes", "P", "intermediate_ip_bytes", "mean", "B"),
    ("bytes", "  IKE_AUTH bytes (Ed25519 certs + AUTH)", "P", "auth_ip_bytes", "mean", "B"),
    ("bytes", "Largest single handshake packet", "P", "largest_message_ip_bytes", "mean", "B"),
    ("bytes", "Teardown (DELETE) bytes", "P", "teardown_ip_bytes", "mean", "B"),
    ("bytes", "IP fragments in the whole capture", "P", "ip_fragments", "mean", "count"),
    ("rtt", "Ping round trip, no tunnel, median", "S", "ping_rtt_plain", "median", "ms"),
    ("rtt", "Ping round trip, through ESP, median", "S", "ping_rtt_esp", "median", "ms"),
]


def collect():
    rows = []
    for mode in MODES:
        runs = runs_of(mode)
        if not runs:
            continue
        per = {r: {"S": read_bench(RES / mode / f"{mode}_run{r}.csv"),
                   "P": read_bench(RES / mode / f"{mode}_run{r}_pcap.csv"),
                   "M": memory(mode, r)} for r in runs}
        for grp, text, src, metric, col, unit in KPIS:
            vals = [num(per[r][src].get(metric, {}), col) for r in runs]
            m, ci, n = mean_ci(vals)
            rows.append((grp, text, mode, m, ci, n, unit))
        # paired ESP added delay
        vals = []
        for r in runs:
            a, b = num(per[r]["S"].get("ping_rtt_esp", {}), "median"), num(per[r]["S"].get("ping_rtt_plain", {}), "median")
            vals.append(a - b if a is not None and b is not None else None)
        m, ci, n = mean_ci(vals)
        rows.append(("rtt", "Added delay through ESP (paired), median", mode, m, ci, n, "ms"))
        for side, who in (("cl", "initiator"), ("gw", "responder")):
            for phase, ptxt in (("idle_config_loaded", "idle, config loaded"), ("after_cycles", "after 100 handshakes")):
                for key, ktxt in (("VmRSS_kB", "resident memory (RSS)"),
                                  ("RssAnon_kB", "private memory (heap/stack, RssAnon)"),
                                  ("VmHWM_kB", "peak resident memory (VmHWM)")):
                    if phase == "idle_config_loaded" and key == "VmHWM_kB":
                        continue
                    vals = [num(per[r]["M"].get((side, phase), {}), key) for r in runs]
                    vals = [v * 1024 if v is not None else None for v in vals]
                    m, ci, n = mean_ci(vals)
                    rows.append(("memory", f"charon {who}, {ktxt}, {ptxt}", mode, m, ci, n, "bytes"))
        vals = [num(per[r]["M"].get(("cl", "after_cycles"), {}), "Threads") for r in runs]
        m, ci, n = mean_ci(vals)
        rows.append(("memory", "charon threads", mode, m, ci, n, "count"))
    return rows


def footprint():
    d = {}
    with open(RES / "footprint.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            d[r["item"]] = int(float(r["bytes"]))
    return d


def compile_counts():
    """(files, pass 1 compiled, pass 3 compiled) from the ESP32 compile attempt."""
    try:
        with open(COMPILE / "results.csv", encoding="utf-8") as fh:
            p1 = list(csv.DictReader(fh))
        with open(COMPILE / "results_pass2_stubbed_headers.csv", encoding="utf-8") as fh:
            p2 = list(csv.DictReader(fh))
    except OSError:
        return None
    return (len(p1), sum(r["result"] == "compiled" for r in p1),
            sum(r["result_stubs_and_err_t_renamed"] == "compiled" for r in p2))


def pc_time(ref, build):
    m, ci = ref[f"our_vpn_{build}_pc_handshake_ms"], ref[f"our_vpn_{build}_pc_handshake_ci"]
    return "n/a" if m is None else f"{m:.2f}" + (f" ± {ci:.2f}" if ci else "") + " ms"


def fmt(v, unit, ci=None):
    if v is None:
        return "n/a"
    if unit == "bytes" or unit == "B":
        s = f"{v:,.0f}"
        c = f" ± {ci:,.0f}" if ci is not None else ""
    elif unit == "count":
        s = f"{v:.1f}".rstrip("0").rstrip(".")
        c = f" ± {ci:.1f}" if ci else ""
    else:
        s = f"{v:.2f}"
        c = f" ± {ci:.2f}" if ci is not None else ""
    return s + c


def main():
    rows = collect()
    with open(RES / "kpi_summary.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["group", "kpi", "mode", "mean", "ci95", "runs", "unit"])
        for g, k, mode, m, ci, n, u in rows:
            w.writerow([g, k.strip(), mode, "" if m is None else f"{m:.4f}",
                        "" if ci is None else f"{ci:.4f}", n, u])

    present = [m for m in MODES if any(r[2] == m for r in rows)]
    table = {}
    for g, k, mode, m, ci, n, u in rows:
        table.setdefault((g, k, u), {})[mode] = (m, ci, n)

    fp = footprint()
    ref = reference()
    L = ["# strongSwan 6.1.0 in Docker: results (test 7, option A)", "",
         "Generated by `compare_strongswan.py`. Values are the mean over runs ± 95 % CI "
         "(Student t); n = runs per mode (100 handshakes each).", ""]

    L += ["## 1. Per key-exchange mode", "",
          "| KPI | " + " | ".join(LABEL[m] for m in present) + " | unit |",
          "|---|" + "---|" * len(present) + "---|"]
    for (g, k, u), vals in table.items():
        cells = [fmt(vals[m][0], u, vals[m][1]) if m in vals else "n/a" for m in present]
        L.append(f"| {k} | " + " | ".join(cells) + f" | {u} |")

    # ---- install footprint vs ESP32 flash
    core = fp["charon_binary"] + fp["libcharon"] + fp["libstrongswan"]
    min_set = core + fp["plugins_minimal_set"]
    with_ossl = min_set + fp["libcrypto"]
    all_in = core + fp["plugins_all"] + fp["libcrypto"] + fp["libssl"] + fp["musl_libc"] + fp["swanctl_binary"]
    ours_c, ours_q = ref["our_vpn_classical_firmware_compiled"], ref["our_vpn_pqc_firmware_compiled"]
    L += ["", "## 2. Code size vs the ESP32 flash", "",
          f"ESP32 app partition (default): **{ESP32_APP_PARTITION:,} B** for the whole program. "
          "strongSwan sizes are x86-64 Alpine binaries (Xtensa code would differ, "
          "but the order of magnitude is what matters here).", "",
          "| What | Bytes | % of ESP32 app partition |", "|---|---|---|"]
    for name, b in (("charon + libcharon + libstrongswan (no plugins)", core),
                    ("+ smallest plugin set that can run this test (11 plugins)", min_set),
                    ("+ OpenSSL libcrypto 3.5 (needed for ML-KEM)", with_ossl),
                    (f"Everything installed (all {fp['plugins_count']} plugins, libcrypto, libssl, musl, swanctl)", all_in)):
        L.append(f"| {name} | {b:,} | {100 * b / ESP32_APP_PARTITION:.0f} % |")
    for name, b in (("**Our VPN, classical: whole ESP32 firmware** (Wi-Fi, TCP/IP, VPN, benchmark code)", ours_c),
                    ("**Our VPN, post-quantum: whole ESP32 firmware** (+ ML-KEM-512, ML-DSA-44)", ours_q)):
        if b:
            L.append(f"| {name} | {b:,} | {100 * b / ESP32_APP_PARTITION:.0f} % |")

    # ---- memory vs ESP32 heap
    heap_total = ref["esp32_heap_total"]
    ours_peak = ref["our_vpn_classical_heap_peak"]
    L += ["", "## 3. Memory vs the ESP32 heap", "",
          f"ESP32 heap in total (arduino-esp32 3.3.12, measured in test 4): **{heap_total:,.0f} B**. "
          f"Our classical VPN's whole program peaks at **{ours_peak:,.0f} B** of it (test 4)." if heap_total else "",
          "", "| charon (initiator), after 100 handshakes | " + " | ".join(LABEL[m] for m in present) +
          " | × the ESP32's whole heap |", "|---|" + "---|" * len(present) + "---|"]
    for key in ("charon initiator, private memory (heap/stack, RssAnon), after 100 handshakes",
                "charon initiator, resident memory (RSS), after 100 handshakes",
                "charon initiator, peak resident memory (VmHWM), after 100 handshakes"):
        vals = table.get(("memory", key, "bytes"), {})
        worst = max((v[0] for v in vals.values() if v[0]), default=None)
        L.append(f"| {key.split(', ', 1)[1]} | " + " | ".join(fmt(vals[m][0], "bytes") if m in vals else "n/a"
                                                          for m in present) +
                 (f" | {worst / heap_total:.1f}× |" if worst and heap_total else " | |"))

    # ---- handshake next to our VPN (protocol bytes and messages are comparable; times are not)
    hs_bytes = table.get(("bytes", "Handshake bytes on the link (IP packets)", "B"), {})
    hs_msgs = table.get(("bytes", "Handshake messages", "count"), {})
    hs_time = table.get(("handshake", "IKE handshake on the wire (pcap), median", "ms"), {})
    L += ["", "## 4. Handshake next to our VPN", "",
          "| | Handshake bytes | Messages | Handshake time on the same PC (median) | Post-quantum key exchange | "
          "Post-quantum authentication |",
          "|---|---|---|---|---|---|"]
    for m in present:
        if m in hs_bytes:
            t = fmt(hs_time[m][0], "ms", hs_time[m][1]) + " ms" if m in hs_time else "n/a"
            L.append(f"| strongSwan, {LABEL[m]} (IP packets, measured) | {hs_bytes[m][0]:,.0f} | {hs_msgs[m][0]:.0f} | {t} | "
                     f"{'no' if m == 'classical' else 'yes (ML-KEM)'} | no (Ed25519; no ML-DSA in 6.1.0) |")
    for build, name, pq in (("classical", "classical", "no (X25519) | no (Ed25519)"),
                            ("pqc", "post-quantum", "yes (ML-KEM-512) | **yes (ML-DSA-44)**")):
        b, n, how = table_bytes(ref, build)
        L.append(f"| Our VPN, {name} ({how}) | {b:,.0f} | {n:.0f} | {pc_time(ref, build)} | {pq} |")
    ours_ip = bool(ref.get("our_vpn_classical_pc_ip_bytes"))
    L += ["", "strongSwan's bytes include the IP and UDP headers of every packet; " + (
          "so do our VPN's, captured with tcpdump on the same PC (MTU 1,500, segmentation offloads off), including the "
          "TCP connection set-up and ACKs that IKEv2 over UDP does not need. " if ours_ip else
          "our VPN's are the TCP payload (add 40 B per message for IP + TCP headers, plus the TCP connection set-up). ")
          + "Our post-quantum handshake is "
          "larger than strongSwan's ML-KEM modes because it also carries two ML-DSA-44 signatures (2,420 B each), "
          "which strongSwan cannot send at all.", "",
          "**Handshake time is compared on the PC only.** strongSwan cannot run on the ESP32, so it was timed between two "
          "Linux containers on this PC. Our VPN's time in this table was measured the same way, on the same PC: the real "
          "gateway code and a simulated ESP32 that speaks the ESP32's exact protocol, in Linux (WSL2 Ubuntu) on the same PC, 3 runs × 100 "
          "handshakes per build (`../tools/run_our_vpn_pc_handshake.sh`). Our VPN's ESP32 times from test 4 are NOT put "
          "next to strongSwan's, because that would compare a 240 MHz microcontroller on Wi-Fi with an x86 PC. Differences: "
          "strongSwan's time is taken from a packet capture (first to last handshake packet), so it leaves out the work "
          "before its first packet; ours runs from the client's TCP connect (including the TCP set-up and the client's "
          "first key generation) to the check of the final tag, so it is the longer measure. Our gateway is Python "
          "(crypto in C via ctypes) while strongSwan is C, which works against us.", ""]

    # ---- why it does not run on the ESP32, factor by factor, with our VPN's answer
    cc = compile_counts()
    worst_anon = max((v[0] for v in table.get(("memory", "charon initiator, private memory (heap/stack, RssAnon), "
                                                          "after 100 handshakes", "bytes"), {}).values() if v[0]), default=None)
    L += ["## 5. Why strongSwan does not run on a constrained device (and what our VPN does instead)", "",
          "| Factor | strongSwan 6.1.0 | Our VPN on the same ESP32 |", "|---|---|---|"]
    if cc:
        L.append(f"| Builds with the ESP32 compiler (arduino-esp32 3.3.12, ESP-IDF 5.5.5) | **{cc[1]} of {cc[0]}** core files "
                 f"compile as they are; {cc[2]} of {cc[0]} even with the missing headers faked and a name clash fixed "
                 "(`esp32_compile_attempt/`) | builds and runs (test 4) |")
    L += ["| Operating system it needs | Linux kernel IPsec (XFRM) and netlink routes, `dlopen` plugins, Unix-socket "
          "control channel (VICI), `mmap`, `syslog`, process privileges: none of these exist in ESP-IDF | "
          "plain lwIP TCP sockets and ESP-IDF only; the tunnel is inside the program |"]
    if ours_q:
        L.append(f"| Code size | {with_ossl / 1e6:.2f} MB for the smallest runnable set with OpenSSL, "
                 f"{with_ossl / ESP32_APP_PARTITION:.1f}× the ESP32's app partition | whole firmware "
                 f"{ours_q / 1e6:.2f} MB post-quantum ({100 * ours_q / ESP32_APP_PARTITION:.0f} % of the partition) |")
    if worst_anon and heap_total:
        L.append(f"| Memory | charon's private memory alone {worst_anon / 1e6:.1f} MB, {worst_anon / heap_total:.1f}× "
                 f"the ESP32's whole heap | whole program peak {ours_peak:,.0f} B "
                 f"({100 * ours_peak / heap_total:.0f} % of the heap, classical) |")
    L += ["| Post-quantum crypto library | OpenSSL 3.5 (ML-KEM); the ESP32's mbedTLS has no ML-KEM | "
          "mlkem-native and mldsa-native compiled into the firmware |",
          "| Post-quantum authentication | none (no ML-DSA in strongSwan 6.1.0) | ML-DSA-44 signatures both ways |", ""]
    (RES / "comparison.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"wrote {RES / 'comparison.md'} and {RES / 'kpi_summary.csv'}")


if __name__ == "__main__":
    main()
