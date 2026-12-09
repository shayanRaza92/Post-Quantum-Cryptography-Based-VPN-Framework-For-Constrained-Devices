#!/usr/bin/env python3
"""
Turns the WireGuard runs into the KPI tables for the report:

  1. With vs without WireGuard (same firmware, same run): delay, throughput, loss
  2. What it costs to set up a tunnel on the ESP32: clock, handshake time, bytes, crypto
  3. Memory and flash (and the library's own cost, if a WG_ENABLED 0 run is given)
  4. Side by side with our VPN (4_whole_vpn) and mutual TLS (5_tls_vs_vpn), if their CSVs are given
  5. Why the existing VPNs do not fit a post-quantum constrained device: measured ESP32 limits
     against the published sizes the post-quantum versions would need

Run from 6_wireguard (only --wg is required; add the others when you have them):
    ../../.venv/bin/python compare_wireguard.py \
        --wg results/wg/esp32_wg_run{1,2,3}.csv \
        --pcap results/wg/wg_run{1,2,3}_pcap.csv \
        --plain-build results/no_wg_build/esp32_nowg_run1.csv \
        --vpn ../4_whole_vpn/results/classical/esp32_results_run{1,2,3}.csv \
        --tls ../5_tls_vs_vpn/results/classical/esp32_tls_run1.csv

With several runs, each KPI is the mean over the runs +- the 95% confidence interval (Student t),
the same method as 4_whole_vpn/aggregate_runs.py. A KPI that is a median per run contributes that median.
Writes results/comparison.md and results/kpi_summary.csv (the graphs read the CSV).
"""
import argparse
import csv
import math
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
T95 = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}

# Published sizes (bytes). Sources are listed in README.md ("Published numbers used").
WG_INIT, WG_RESP, WG_DATA_OVERHEAD = 148, 92, 32           # WireGuard whitepaper, section 5.4
WG_MTU = 1420                                              # default WireGuard interface MTU (Linux and the ESP32 library)
MLKEM512_PK, MLKEM512_CT = 800, 768                        # FIPS 203
MLDSA44_PK, MLDSA44_SIG = 1312, 2420                       # FIPS 204
MCELIECE460896_PK = 524160                                 # Classic McEliece, parameter set 460896 (used by Rosenpass)


def load(path):
    with open(path) as f:
        return {(r["id"], r["metric"]): r for r in csv.DictReader(f)}


def values(runs, pid, metric, col="median"):
    return [float(r[(pid, metric)][col]) for r in runs if (pid, metric) in r and int(float(r[(pid, metric)]["n"])) > 0]


def summarize(vals):
    """(mean, half-width of 95% CI or None, n)"""
    if not vals:
        return None, None, 0
    m = statistics.mean(vals)
    if len(vals) < 2:
        return m, None, 1
    t = T95.get(len(vals), 1.96)
    return m, t * statistics.stdev(vals) / math.sqrt(len(vals)), len(vals)


def fmt(m, ci, unit, digits=1):
    if m is None:
        return "not measured"
    scale_kb = unit == "KB"
    s = f"{m:,.{digits}f}"
    if ci is not None:
        s += f" ± {ci:,.{digits}f}"
    return f"{s} {unit}".strip() if not scale_kb else f"{s} KB"


class Table:
    def __init__(self):
        self.rows = []     # for kpi_summary.csv

    def kpi(self, group, label, runs, pid, metric, col="median", unit="", scale=1.0, digits=1):
        m, ci, n = summarize([v * scale for v in values(runs, pid, metric, col)])
        self.rows.append({"group": group, "kpi": label, "id": pid, "metric": metric, "column": col,
                          "mean": "" if m is None else f"{m:.4f}", "ci95": "" if ci is None else f"{ci:.4f}",
                          "runs": n, "unit": unit})
        return m, ci, n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wg", nargs="+", required=True, type=Path, help="ESP32 runs with WG_ENABLED 1")
    ap.add_argument("--pcap", nargs="*", default=[], type=Path, help="*_pcap.csv from analyze_handshake_pcap.py")
    ap.add_argument("--plain-build", nargs="*", default=[], type=Path, help="ESP32 runs with WG_ENABLED 0")
    ap.add_argument("--vpn", nargs="*", default=[], type=Path, help="our VPN: 4_whole_vpn esp32_results_run*.csv")
    ap.add_argument("--tls", nargs="*", default=[], type=Path, help="mutual TLS: 5_tls_vs_vpn esp32_tls_run*.csv")
    ap.add_argument("--out", type=Path, default=HERE / "results")
    a = ap.parse_args()

    wg = [load(p) for p in a.wg]
    pc = [load(p) for p in a.pcap]
    nowg = [load(p) for p in a.plain_build]
    vpn = [load(p) for p in a.vpn]
    tls = [load(p) for p in a.tls]
    T = Table()
    md = ["# WireGuard on the ESP32: results", "",
          f"WireGuard runs: {len(wg)}, handshake captures: {len(pc)}, no-WireGuard builds: {len(nowg)}, "
          f"our-VPN runs: {len(vpn)}, TLS runs: {len(tls)}.",
          "Values are the mean over runs ± 95% confidence interval (no ± when there is one run).", ""]

    # ------------------------------------------------------------------ 1
    md += ["## 1. With vs without WireGuard (same ESP32, same Wi-Fi, same run, measured alternately)", "",
           "| KPI | No VPN | WireGuard | Difference |", "|---|---:|---:|---:|"]
    for proto in ("udp", "tcp"):
        for size in ("64B", "1023B"):
            d = T.kpi("rtt", f"{proto.upper()} round trip {size} (median), no VPN", wg, "T3", f"rtt_{proto}_direct_{size}", unit="ms")
            w = T.kpi("rtt", f"{proto.upper()} round trip {size} (median), WireGuard", wg, "T3", f"rtt_{proto}_wireguard_{size}", unit="ms")
            add = T.kpi("rtt", f"{proto.upper()} added delay {size}", wg, "T3", f"added_latency_{proto}_median_{size}", "mean", "ms", digits=2)
            md.append(f"| {proto.upper()} round trip, {size} (median) | {fmt(d[0], d[1], 'ms', 2)} | {fmt(w[0], w[1], 'ms', 2)} "
                      f"| {fmt(add[0], add[1], 'ms', 2)} |")
    for pid, metric_d, metric_w, label, unit in (
            ("T4", "tcp_goodput_direct", "tcp_goodput_wireguard", "TCP upload speed (median of reps)", "kbps"),
            ("T4", "udp_offered_direct", "udp_offered_wireguard", "UDP send rate the ESP32 reached", "kbps"),
            ("T4", "udp_delivered_direct", "udp_delivered_wireguard", "UDP rate that arrived", "kbps"),
            ("T4", "udp_loss_direct", "udp_loss_wireguard", "UDP packet loss", "%")):
        d = T.kpi("throughput", f"{label}, no VPN", wg, pid, metric_d, unit=unit)
        w = T.kpi("throughput", f"{label}, WireGuard", wg, pid, metric_w, unit=unit)
        # Paired difference: worked out inside each run (both paths measured side by side), then averaged,
        # so a run on a faster or slower Wi-Fi moment does not hide the WireGuard effect.
        dv, wv = values(wg, pid, metric_d), values(wg, pid, metric_w)
        pairs = list(zip(dv, wv))
        if unit != "%":
            m, ci, _ = summarize([(b - a) / a * 100 for a, b in pairs if a])
            diff = "" if m is None else f"{m:+.1f}" + (f" ± {ci:.1f}" if ci is not None else "") + " %"
        else:
            m, ci, _ = summarize([b - a for a, b in pairs])
            diff = "" if m is None else f"{m:+.2f}" + (f" ± {ci:.2f}" if ci is not None else "") + " points"
        T.rows.append({"group": "throughput", "kpi": f"{label}, WireGuard vs no VPN (paired)", "id": pid,
                       "metric": f"{metric_w}/{metric_d}", "column": "median",
                       "mean": "" if m is None else f"{m:.4f}", "ci95": "" if ci is None else f"{ci:.4f}",
                       "runs": len(pairs), "unit": "%" if unit != "%" else "points"})
        md.append(f"| {label} | {fmt(d[0], d[1], unit)} | {fmt(w[0], w[1], unit)} | {diff} |")
    md += ["", "Difference column: worked out within each run (WireGuard and no VPN measured side by side), then "
           "averaged over the runs. The absolute speeds vary a lot between runs because the shared Wi-Fi's speed "
           "changed; the paired difference is the fair measure of WireGuard's effect."]
    md += ["", f"Per-packet size cost of WireGuard (protocol arithmetic): the whole inner IP packet is padded to a "
           f"multiple of 16 B, gets {WG_DATA_OVERHEAD} B (16 B header + 16 B tag), and goes inside a new IPv4 + UDP "
           "header (28 B)."]
    for payload in (64, 1023):
        plain = payload + 28
        tunneled = -(-plain // 16) * 16 + WG_DATA_OVERHEAD + 28
        md.append(f"* {payload} B UDP message: {plain:,} B as an IP packet without the VPN, {tunneled:,} B with WireGuard "
                  f"(+{tunneled - plain} B, +{(tunneled - plain) / plain * 100:.0f} %).")
    md.append("")

    # ------------------------------------------------------------------ 2
    md += ["## 2. Setting up a tunnel on the ESP32", "", "| KPI | Value |", "|---|---:|"]
    rows2 = [
        ("Wi-Fi join (before anything)", wg, "T0", "wifi_join_time", "mean", "ms", 0),
        ("Getting the real time by NTP (WireGuard needs it)", wg, "T0", "ntp_clock_sync_time", "mean", "ms", 0),
        ("Tunnel up: wg.begin() to first packet back, median", wg, "T2", "tunnel_up_time", "median", "ms", 1),
        ("Tunnel up, p95", wg, "T2", "tunnel_up_time", "p95", "ms", 1),
        ("Time inside wg.begin()", wg, "T2", "wg_begin_call", "median", "ms", 2),
        ("Failed tunnel set-ups (of 100)", wg, "T2", "handshake_failures", "mean", "", 1),
        ("Handshake on the wire (pcap), median", pc, "P1", "handshake_on_wire_time", "median", "ms", 1),
        ("  of which the laptop's work (pcap)", pc, "P1", "laptop_response_time", "median", "ms", 2),
        ("  of which Wi-Fi + the ESP32's work on the reply (pcap)", pc, "P1", "esp32_confirm_time", "median", "ms", 1),
        ("Handshake bytes, UDP payload (pcap)", pc, "P1", "handshake_bytes_on_wire", "mean", "B", 0),
        ("Repeated initiations (no handshake completed)", pc, "P1", "initiations_without_completed_handshake", "mean", "", 0),
        ("X25519 key pair (WireGuard library code)", wg, "T1", "x25519_keygen", "median", "ms", 2),
        ("X25519 Diffie-Hellman (WireGuard library code)", wg, "T1", "x25519_shared_secret", "median", "ms", 2),
        ("ChaCha20-Poly1305 encrypt, 64 B", wg, "T1", "chacha20poly1305_encrypt_64B", "median", "ms", 3),
        ("ChaCha20-Poly1305 encrypt, 1023 B", wg, "T1", "chacha20poly1305_encrypt_1023B", "median", "ms", 3),
        ("Tunnel up with the clock set to 1970 (1 = yes)", wg, "T5", "tunnel_up_with_clock_1970", "mean", "", 0),
        ("Tunnel up after the clock was fixed (1 = yes)", wg, "T5", "tunnel_up_after_clock_fixed", "mean", "", 0),
    ]
    for label, runs, pid, metric, col, unit, dig in rows2:
        m, ci, _ = T.kpi("setup", label, runs, pid, metric, col, unit, digits=dig)
        md.append(f"| {label} | {fmt(m, ci, unit, dig)} |")
    x = summarize(values(wg, "T1", "x25519_shared_secret"))[0]
    if x:
        md += ["", f"The ESP32's handshake work is about 4 to 5 X25519 operations (1 key pair, 2 DH for message 1, "
               f"2 DH to read the reply): about {4 * x:,.0f} to {5 * x:,.0f} ms with the library's X25519. "
               "If tunnel-up times are much longer than the on-wire handshake and spread over a few hundred ms, "
               "that is the library's periodic timer starting the handshake, not the crypto."]
    fixed = summarize(values(wg, "T5", "tunnel_up_after_clock_fixed", "mean"))[0]
    if fixed is not None and fixed < 1:
        md += ["", "T5 with the clock fixed: in the capture the laptop does answer the ESP32's new initiation, but "
               "WireGuard for Windows starts its own handshake towards the ESP32 at the same moment (it still has "
               "packets queued from the 1970 attempt). The two crossing handshakes leave WireGuard-ESP32 without "
               "working keys until the next attempt, which T3 makes about 10 s later and which succeeds. "
               "So the 1970 clock is what fails; a 0 after the fix means \"not within the timeout\"."]
    md.append("")

    # ------------------------------------------------------------------ 3
    md += ["## 3. Memory and flash", "", "| KPI | Value |", "|---|---:|"]
    rows3 = [
        ("Heap in total", wg, "T7", "heap_total"),
        ("Heap free before WireGuard starts", wg, "T7", "heap_free_before_wireguard"),
        ("Heap used by one tunnel (median)", wg, "T2", "tunnel_heap_cost"),
        ("Heap lost per reconnect (wg.end() not giving memory back)", wg, "T2", "heap_lost_per_reconnect"),
        ("Heap peak used, whole program", wg, "T7", "heap_peak_used"),
        ("Largest free heap block at the end", wg, "T7", "heap_largest_free_block"),
        ("Firmware size, with WireGuard", wg, "T7", "flash_firmware_size"),
        ("Firmware size, same sketch without WireGuard", nowg, "T7", "flash_firmware_size"),
        ("Heap peak used, same sketch without WireGuard", nowg, "T7", "heap_peak_used"),
    ]
    got = {}
    for label, runs, pid, metric in rows3:
        m, ci, _ = T.kpi("memory", label, runs, pid, metric, "mean" if pid == "T7" else "median", "bytes", digits=0)
        got[metric + ("_nowg" if runs is nowg else "")] = m
        md.append(f"| {label} | {fmt(m, ci, 'B', 0)} |")
    if got.get("flash_firmware_size") and got.get("flash_firmware_size_nowg"):
        md.append(f"| **Flash cost of the WireGuard library** | **{got['flash_firmware_size'] - got['flash_firmware_size_nowg']:,.0f} B** |")
    md.append("")

    # ------------------------------------------------------------------ 4
    if vpn or tls:
        md += ["## 4. WireGuard next to our VPN and mutual TLS 1.3 (all classical, same ESP32)", "",
               "| KPI | WireGuard | Our VPN | Mutual TLS 1.3 |", "|---|---:|---:|---:|"]
        rows4 = [
            ("Handshake bytes (protocol payload)", (pc, "P1", "handshake_bytes_on_wire", "mean"),
             (vpn, "B2", "handshake_bytes_on_wire", "mean"), (tls, "T2", "handshake_bytes_on_wire", "mean"), "B", 0),
            ("Handshake time on the ESP32, median (see note)", (wg, "T2", "tunnel_up_time", "median"),
             (vpn, "B2", "handshake_msg1_to_msg4", "median"), (tls, "T2", "tls_handshake", "median"), "ms", 1),
            ("WireGuard handshake on the wire, median (pcap; without making message 1)",
             (pc, "P1", "handshake_on_wire_time", "median"), None, None, "ms", 1),
            ("Added delay, 64 B (median)", (wg, "T3", "added_latency_tcp_median_64B", "mean"),
             (vpn, "B3", "added_latency_median_64B", "mean"), (tls, "T3", "added_latency_median_64B", "mean"), "ms", 2),
            ("Added delay, 1023 B (median)", (wg, "T3", "added_latency_tcp_median_1023B", "mean"),
             (vpn, "B3", "added_latency_median_1023B", "mean"), (tls, "T3", "added_latency_median_1023B", "mean"), "ms", 2),
            ("Heap peak used, whole program", (wg, "T7", "heap_peak_used", "mean"),
             (vpn, "B7", "heap_peak_used", "mean"), (tls, "T7", "heap_peak_used", "mean"), "B", 0),
            ("Firmware size", (wg, "T7", "flash_firmware_size", "mean"),
             (vpn, "B7", "flash_firmware_size", "mean"), (tls, "T7", "flash_firmware_size", "mean"), "B", 0),
            ("Post-quantum", None, None, None, "", 0),
            ("Authenticates the device (signature)", None, None, None, "", 0),
        ]
        for label, w, v, t, unit, dig in rows4:
            if w is not None and v is None:   # a WireGuard-only row
                m, ci, _ = T.kpi("vs_others", f"{label}, WireGuard", w[0], w[1], w[2], w[3], unit, digits=dig)
                md.append(f"| {label} | {fmt(m, ci, unit, dig)} | n/a | n/a |")
                continue
            if w is None:
                answer = {"Post-quantum": ("No (X25519 only)", "Yes, in PQC_VPN (ML-KEM-512 + ML-DSA-44)",
                                           "Yes, with PQC groups and certificates"),
                          "Authenticates the device (signature)": ("No: static X25519 keys, no signatures",
                                                                   "Yes (Ed25519 / ML-DSA-44)", "Yes (certificates)")}[label]
                md.append(f"| {label} | {answer[0]} | {answer[1]} | {answer[2]} |")
                continue
            cells = []
            for name, (runs, pid, metric, col) in (("WireGuard", w), ("Our VPN", v), ("TLS", t)):
                m, ci, _ = T.kpi("vs_others", f"{label}, {name}", runs, pid, metric, col, unit, digits=dig)
                cells.append(fmt(m, ci, unit, dig))
            md.append(f"| {label} | " + " | ".join(cells) + " |")
        md += ["", "Notes: WireGuard's handshake bytes are UDP payload; the VPN's and TLS's are TCP payload, and they "
               "also need a TCP connection first (WireGuard does not). WireGuard's ESP32-side time is wg.begin() to the "
               "first packet back, so it includes the library's start-up and timer and one data round trip; the pcap "
               "row is the handshake alone but starts after the ESP32 has made message 1 (about 3 X25519, see section 2). "
               "Our VPN's and TLS's times start when the client starts its key exchange. WireGuard's added delay here "
               "is the TCP one, like the other two. Heap peak is the whole program's, and in this test it is set by "
               "the UDP throughput test's send buffers (the build without WireGuard reaches the same peak). "
               "**The WireGuard firmware is built on Arduino core 2.0.17, the others on 3.3.12**, so firmware size "
               "and heap are only roughly comparable; the like-for-like WireGuard cost is in section 3. "
               "**The server side differs**: all three ran on a 2.4 GHz phone hotspot, but WireGuard's server was a "
               "Windows PC and the runs were on a different day from tests 4 and 5 (Linux laptop). "
               "Bytes, failures, heap and flash do not depend on the network; times and added delays are "
               "comparable in size, not to the millisecond.", ""]

    # ------------------------------------------------------------------ 5
    heap_total = summarize(values(wg, "T7", "heap_total", "mean"))[0]
    heap_free = summarize(values(wg, "T7", "heap_free_before_wireguard", "mean"))[0]
    block = summarize(values(wg, "T7", "heap_largest_free_block", "mean"))[0]
    md += ["## 5. Why WireGuard does not fit a post-quantum constrained device", "",
           "Measured ESP32 limits (this run) against what each option would need (published sizes).", "",
           "| Requirement | Needs | ESP32 / protocol limit | Fits? |", "|---|---:|---:|---|"]

    def fits(need, limit):
        if limit is None:
            return "measure first"
        return "yes" if need <= limit else f"**no** ({need / limit:.1f}x too big)"
    feas = [
        ("WireGuard handshake message 1 in one UDP packet (classical)", WG_INIT, WG_MTU, "B", "MTU"),
        ("Post-quantum WireGuard message: ML-KEM-512 public key + ciphertext", MLKEM512_PK + MLKEM512_CT, WG_MTU, "B", "MTU"),
        ("Post-quantum WireGuard message: one ML-DSA-44 signature", MLDSA44_SIG, WG_MTU, "B", "MTU"),
        ("Rosenpass (post-quantum add-on for WireGuard): the peer's Classic McEliece-460896 public key",
         MCELIECE460896_PK, heap_free, "B", "free heap"),
        ("Same key against the ESP32's whole heap", MCELIECE460896_PK, heap_total, "B", "heap total"),
        ("Same key against the largest single free block", MCELIECE460896_PK, block, "B", "largest block"),
    ]
    for label, need, limit, unit, what in feas:
        lim = "not measured" if limit is None else f"{limit:,.0f} {unit} ({what})"
        md.append(f"| {label} | {need:,.0f} {unit} | {lim} | {fits(need, limit)} |")
        T.rows.append({"group": "feasibility", "kpi": label, "id": "", "metric": what, "column": "",
                       "mean": f"{need}", "ci95": "" if limit is None else f"{limit:.0f}", "runs": "", "unit": unit})
    md += ["", "Things that cannot be shown as one number, but that the runs above give evidence for:",
           "* **No post-quantum security.** WireGuard's key exchange is X25519 only (section 2, T1).",
           "* **Needs the real time.** Every handshake carries a timestamp (T0 NTP cost, T5 result).",
           "* **No device authentication beyond a static key**, and every peer must be configured by hand on the "
           "server (AllowedIPs); there is no signature or certificate to revoke.",
           "* **Library maintenance.** The common ESP32 WireGuard library does not build on the current Arduino "
           "core (3.x); the test had to use core 2.0.17.", ""]

    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "comparison.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    with open(a.out / "kpi_summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["group", "kpi", "id", "metric", "column", "mean", "ci95", "runs", "unit"])
        w.writeheader()
        w.writerows(T.rows)
    print("\n".join(md))
    print(f"\nWrote {a.out / 'comparison.md'} and {a.out / 'kpi_summary.csv'}")


if __name__ == "__main__":
    main()
