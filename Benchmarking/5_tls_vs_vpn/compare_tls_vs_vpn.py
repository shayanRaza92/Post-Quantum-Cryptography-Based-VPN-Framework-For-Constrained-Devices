#!/usr/bin/env python3
"""
Puts the ESP32 results of our VPN (4_whole_vpn) and of mutual TLS 1.3 (this folder) side by side.

Each argument takes one or more run files (.csv saved by capture_esp32_bench.py). With several runs,
the value shown is the mean of the runs' medians, with the lowest and highest run in brackets.

Run from FYP/Benchmarking/5_tls_vs_vpn, for example:
    ../../.venv/bin/python compare_tls_vs_vpn.py \\
        --vpn-pqc ../4_whole_vpn/results/pqc/esp32_results_run{1,2,3}.csv \\
        --tls-pqc results/pqc/esp32_tls_run{1,2,3}.csv \\
        --vpn-classical ../4_whole_vpn/results/classical/esp32_results_run{1,2,3}.csv \\
        --tls-classical results/classical/esp32_tls_run{1,2,3}.csv
"""
import argparse
import csv
from pathlib import Path
from statistics import mean

# (what it measures, VPN metric, TLS metric, unit, decimals)
ROWS = [
    ("Handshake time (median)",            ("B2", "handshake_msg1_to_msg4", "median"),        ("T2", "tls_handshake", "median"),                  "ms", 1),
    ("Handshake time (p95)",               ("B2", "handshake_msg1_to_msg4", "p95"),           ("T2", "tls_handshake", "p95"),                     "ms", 1),
    ("TCP connect + handshake (median)",   ("B2", "connect_plus_handshake_total", "median"),  ("T2", "connect_plus_handshake_total", "median"),   "ms", 1),
    ("Handshake failures (of 100)",        ("B2", "handshake_failures", "median"),            ("T2", "handshake_failures", "median"),             "", 0),
    ("Bytes on the wire per handshake",    ("B2", "handshake_bytes_on_wire", "median"),       ("T2", "handshake_bytes_on_wire", "median"),        "B", 0),
    ("Round trip, 64 B message (median)",  ("B3", "rtt_vpn_encrypted_64B", "median"),         ("T3", "rtt_tls_encrypted_64B", "median"),          "ms", 2),
    ("Round trip, 1023 B message (median)", ("B3", "rtt_vpn_encrypted_1023B", "median"),      ("T3", "rtt_tls_encrypted_1023B", "median"),        "ms", 2),
    ("Added delay vs plain TCP, 64 B",     ("B3", "added_latency_median_64B", "median"),      ("T3", "added_latency_median_64B", "median"),       "ms", 2),
    ("Added delay vs plain TCP, 1023 B",   ("B3", "added_latency_median_1023B", "median"),    ("T3", "added_latency_median_1023B", "median"),     "ms", 2),
    ("Heap peak used (whole run)",         ("B7", "heap_peak_used", "median"),                ("T7", "heap_peak_used", "median"),                 "B", 0),
    ("Task stack never used (of 64 KB)",   ("B7", "task_stack_never_used", "median"),         ("T7", "task_stack_never_used", "median"),          "B", 0),
    ("Firmware size (flash)",              ("B7", "flash_firmware_size", "median"),           ("T7", "flash_firmware_size", "median"),            "B", 0),
]


def load(path):
    out = {}
    with open(path) as f:
        for r in csv.DictReader(f):
            try:
                out[(r["id"], r["metric"])] = {k: float(r[k]) for k in ("mean", "median", "p95", "min", "max")}
            except (KeyError, ValueError):
                continue
    return out


def value(runs, key):
    vals = [r[key[:2]][key[2]] for r in runs if key[:2] in r]
    return vals


def fmt(vals, unit, dec):
    if not vals:
        return "-"
    s = f"{mean(vals):,.{dec}f}"
    if len(vals) > 1 and max(vals) != min(vals):
        s += f" ({min(vals):,.{dec}f}-{max(vals):,.{dec}f})"
    return f"{s} {unit}".strip()


def table(title, vpn_files, tls_files):
    vpn = [load(p) for p in vpn_files]
    tls = [load(p) for p in tls_files]
    print(f"\n### {title}\n")
    print(f"VPN runs: {len(vpn)}, TLS runs: {len(tls)}\n")
    print("| | Our VPN | Mutual TLS 1.3 | TLS / VPN |")
    print("|---|---|---|---|")
    for label, vk, tk, unit, dec in ROWS:
        v, t = value(vpn, vk), value(tls, tk)
        no_ratio = label.startswith("Added") or "never used" in label
        ratio = f"{mean(t) / mean(v):.2f}x" if v and t and mean(v) > 0 and unit in ("ms", "B") and not no_ratio else ""
        print(f"| {label} | {fmt(v, unit, dec)} | {fmt(t, unit, dec)} | {ratio} |")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for side in ("vpn", "tls"):
        for mode in ("pqc", "classical"):
            ap.add_argument(f"--{side}-{mode}", nargs="+", type=Path, default=[])
    a = ap.parse_args()
    if a.vpn_pqc or a.tls_pqc:
        table("Post-quantum: PQC_VPN vs TLS 1.3 with ML-KEM-512 + ML-DSA-44", a.vpn_pqc, a.tls_pqc)
    if a.vpn_classical or a.tls_classical:
        table("Classical: Non_PQC_VPN vs TLS 1.3 with X25519 + Ed25519", a.vpn_classical, a.tls_classical)
    print("\nRatio above 1: TLS is bigger or slower. Below 1: TLS is smaller or faster.")
    print("Note: both use AES-256-GCM, but the VPN's tunnel uses mbedTLS (may use the ESP32's AES hardware),")
    print("while wolfSSL here uses software AES. Handshake crypto is software in both.")


if __name__ == "__main__":
    main()
