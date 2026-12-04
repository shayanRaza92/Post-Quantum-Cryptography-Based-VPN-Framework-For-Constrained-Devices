#!/usr/bin/env python3
"""
Graphs for the TLS-vs-VPN benchmark (classical, same day, same place, same ESP32).

Run from FYP/Benchmarking/5_tls_vs_vpn:
    ../../.venv/bin/python make_graphs.py
    ../../.venv/bin/python make_graphs.py --vpn <vpn run .csv> --tls <tls run .csv> --out results/graphs

Writes 4 PNG files (one finding each) into results/graphs/.
"""
import argparse
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
VPN_COLOR, TLS_COLOR = "#257de0", "#f47230"      # categorical slots 1 and 2 of the chart palette
TEXT, TEXT_2, GRID = "#191919", "#666666", "#e6e6e6"
VPN_NAME, TLS_NAME = "Our VPN", "Mutual TLS 1.3"


def load(path):
    with open(path) as f:
        return {(r["id"], r["metric"]): r for r in csv.DictReader(f)}


def get(run, key, col="median"):
    return float(run[key][col])


def style(ax, ylabel):
    ax.set_ylabel(ylabel, color=TEXT_2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.spines[["left", "bottom"]].set_color("#bbbbbb")
    ax.tick_params(colors=TEXT_2)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def label_bars(ax, bars, fmt):
    for b in bars:
        ax.annotate(fmt(b.get_height()), (b.get_x() + b.get_width() / 2, b.get_height()),
                    xytext=(0, 4), textcoords="offset points", ha="center", va="bottom",
                    color=TEXT, fontsize=10)


def finish(fig, ax, title, subtitle, out):
    ax.set_title(title, loc="left", color=TEXT, fontsize=12, fontweight="bold", pad=22)
    ax.text(0, 1.02, subtitle, transform=ax.transAxes, color=TEXT_2, fontsize=9, va="bottom")
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)
    print("  ", out.relative_to(HERE))


def two_bars(vals, ylabel, title, subtitle, out, fmt):
    fig, ax = plt.subplots(figsize=(6.4, 4.3))
    bars = ax.bar([VPN_NAME, TLS_NAME], vals, width=0.5, color=[VPN_COLOR, TLS_COLOR],
                  edgecolor="white", linewidth=2)
    label_bars(ax, bars, fmt)
    style(ax, ylabel)
    ax.set_ylim(0, max(vals) * 1.18)
    finish(fig, ax, title, subtitle, out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vpn", type=Path, default=HERE / "results/classical_vpn_same_day/esp32_results_run1.csv")
    ap.add_argument("--tls", type=Path, default=HERE / "results/classical/esp32_tls_run1.csv")
    ap.add_argument("--out", type=Path, default=HERE / "results/graphs")
    a = ap.parse_args()
    vpn, tls = load(a.vpn), load(a.tls)
    a.out.mkdir(parents=True, exist_ok=True)
    note = "Classical: X25519 + Ed25519 + AES-256-GCM, same ESP32 and Wi-Fi"
    print("Writing graphs:")

    # 1. Bytes on the wire per handshake
    two_bars([get(vpn, ("B2", "handshake_bytes_on_wire")), get(tls, ("T2", "handshake_bytes_on_wire"))],
             "Bytes per handshake", "TLS sends 4 times more bytes per handshake",
             note, a.out / "fig1_handshake_bytes.png", lambda v: f"{v:,.0f} B")

    # 2. Handshake time: median bar, p95 as a thin line above it
    fig, ax = plt.subplots(figsize=(6.4, 4.3))
    med = [get(vpn, ("B2", "handshake_msg1_to_msg4")), get(tls, ("T2", "tls_handshake"))]
    p95 = [get(vpn, ("B2", "handshake_msg1_to_msg4"), "p95"), get(tls, ("T2", "tls_handshake"), "p95")]
    bars = ax.bar([VPN_NAME, TLS_NAME], med, width=0.5, color=[VPN_COLOR, TLS_COLOR], edgecolor="white", linewidth=2)
    for b, p in zip(bars, p95):
        x = b.get_x() + b.get_width() / 2
        ax.plot([x, x], [b.get_height(), p], color=TEXT_2, linewidth=1.5)
        ax.plot([x - 0.06, x + 0.06], [p, p], color=TEXT_2, linewidth=1.5)
        ax.annotate(f"p95 {p:.0f} ms", (x, p), xytext=(0, 4), textcoords="offset points",
                    ha="center", color=TEXT_2, fontsize=9)
        ax.annotate(f"{b.get_height():.0f} ms", (x, b.get_height() / 2), ha="center", va="center",
                    color="white", fontsize=10, fontweight="bold")
    style(ax, "Handshake time (ms)")
    ax.set_ylim(0, max(p95) * 1.2)
    finish(fig, ax, "TLS handshake takes about 1.6 times longer",
           "Bar: median of 100 handshakes. Line: 95th percentile. Same ESP32 and Wi-Fi", a.out / "fig2_handshake_time.png")

    # 3. Extra delay per message compared with plain TCP (measured in the same run)
    fig, ax = plt.subplots(figsize=(6.4, 4.3))
    sizes = ["64B", "1023B"]
    v = [get(vpn, ("B3", f"added_latency_median_{s}")) for s in sizes]
    t = [get(tls, ("T3", f"added_latency_median_{s}")) for s in sizes]
    x = range(len(sizes))
    w = 0.34
    b1 = ax.bar([i - w / 2 for i in x], v, w, color=VPN_COLOR, edgecolor="white", linewidth=2, label=VPN_NAME)
    b2 = ax.bar([i + w / 2 for i in x], t, w, color=TLS_COLOR, edgecolor="white", linewidth=2, label=TLS_NAME)
    label_bars(ax, list(b1) + list(b2), lambda h: f"{h:.1f} ms")
    ax.set_xticks(list(x), ["64-byte message", "1023-byte message"])
    style(ax, "Extra round-trip time vs plain TCP (ms, median)")
    ax.set_ylim(0, max(v + t) * 1.25)
    ax.legend(frameon=False, loc="upper left", labelcolor=TEXT)
    finish(fig, ax, "TLS adds more delay to each message",
           "Each compared with plain TCP in the same run, 200 round trips per size", a.out / "fig3_added_delay.png")

    # 4. Firmware size
    two_bars([get(vpn, ("B7", "flash_firmware_size")) / 1024, get(tls, ("T7", "flash_firmware_size")) / 1024],
             "Firmware size (KB)", "TLS needs about 95 KB more flash",
             "Whole program, including Wi-Fi and the Arduino core in both", a.out / "fig4_firmware_size.png",
             lambda v: f"{v:,.0f} KB")


if __name__ == "__main__":
    main()
