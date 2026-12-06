#!/usr/bin/env python3
"""Graphs for the strongSwan Docker benchmark (test 7). PNG, 200 dpi, results/graphs/.

Run after compare_strongswan.py (reads results/kpi_summary.csv, results/footprint.csv
and ../6_wireguard/results/kpi_summary.csv). Same look as test 6 (helpers are
imported from 6_wireguard/make_graphs.py); WireGuard keeps its test-6 green,
strongSwan is purple, baselines/limits are grey.
"""
import csv
import importlib.util
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
OUT = RES / "graphs"
spec = importlib.util.spec_from_file_location("wg_graphs", HERE.parent / "6_wireguard" / "make_graphs.py")
wg_graphs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wg_graphs)
style, bars = wg_graphs.style, wg_graphs.bars
WG_C, BASE_C, TEXT, TEXT_2 = wg_graphs.WG_C, wg_graphs.BASE_C, wg_graphs.TEXT, wg_graphs.TEXT_2
SS_C = "#7b5cd6"                                   # strongSwan
SS_RAMP = ["#c9bcf2", "#9c84e6", "#5a3db8"]        # IKE_SA_INIT, IKE_INTERMEDIATE, IKE_AUTH (in order)
MODES = ["classical", "hybrid_mlkem512", "hybrid_mlkem768", "pq_mlkem768"]
LABEL = {"classical": "X25519\n(classical)", "hybrid_mlkem512": "X25519 +\nML-KEM-512",
         "hybrid_mlkem768": "X25519 +\nML-KEM-768", "pq_mlkem768": "ML-KEM-768\nonly"}
ESP32_APP = 1_310_720


def clear_labels(ax):
    for t in ax.texts:
        t.set_bbox(dict(facecolor="white", edgecolor="none", pad=1.5))


def finish(fig, ax, title, subtitle, out):
    clear_labels(ax)
    wg_graphs.finish(fig, ax, title, subtitle, out)


def kpis():
    d = {}
    with open(RES / "kpi_summary.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["mean"]:
                d[(r["kpi"], r["mode"])] = (float(r["mean"]), float(r["ci95"]) if r["ci95"] else 0)
    return d


def wg():
    d = {}
    with open(HERE.parent / "6_wireguard" / "results" / "kpi_summary.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["mean"]:
                d[r["kpi"].strip()] = float(r["mean"])
    return d


def fig_bytes(k, w):
    fig, ax = plt.subplots(figsize=(8, 4.6))
    names = ["WireGuard\n(ESP32)"] + [LABEL[m] for m in MODES]
    xs = list(range(len(names)))
    wg_ip = w["Handshake bytes, UDP payload (pcap)"] + 2 * 28
    ax.bar(0, wg_ip, 0.6, color=WG_C, edgecolor="white", linewidth=2)
    ax.annotate(f"{wg_ip:,.0f}", (0, wg_ip), xytext=(0, 4), textcoords="offset points",
                ha="center", color=TEXT, fontsize=9)
    parts = (("IKE_SA_INIT bytes", "IKE_SA_INIT"), ("IKE_INTERMEDIATE bytes", "IKE_INTERMEDIATE"),
             ("IKE_AUTH bytes (Ed25519 certs + AUTH)", "IKE_AUTH"))
    bottoms = [0] * len(MODES)
    for (key, lab), col in zip(parts, SS_RAMP):
        vals = [k.get((key, m), (0, 0))[0] for m in MODES]
        ax.bar(xs[1:], vals, 0.6, bottom=bottoms, color=col, edgecolor="white", linewidth=2, label=lab)
        bottoms = [b + v for b, v in zip(bottoms, vals)]
    for x, t in zip(xs[1:], bottoms):
        ax.annotate(f"{t:,.0f}", (x, t), xytext=(0, 4), textcoords="offset points",
                    ha="center", color=TEXT, fontsize=9)
    ax.set_xticks(xs, names)
    ax.set_ylim(0, max(bottoms) * 1.15)
    style(ax, "bytes on the link (IP packets)")
    ax.legend(frameon=False, fontsize=8, loc="upper left")
    finish(fig, ax, "IKEv2 handshake: 6 to 14× the bytes of WireGuard",
           "One full handshake (all IP packets, both directions), mean of 3×100. ML-KEM adds an extra exchange or a bigger first one.",
           OUT / "fig1_handshake_bytes.png")


def fig_flash(w):
    fp = {}
    with open(RES / "footprint.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            fp[r["item"]] = int(float(r["bytes"]))
    core = fp["charon_binary"] + fp["libcharon"] + fp["libstrongswan"]
    wg_cost = w["Firmware size, with WireGuard"] - w["Firmware size, same sketch without WireGuard"]
    items = [("WireGuard on the ESP32 (measured)", wg_cost, WG_C),
             ("strongSwan core (charon + 2 libs)", core, SS_C),
             ("+ 11 plugins needed for this test", core + fp["plugins_minimal_set"], SS_C),
             ("+ OpenSSL libcrypto (ML-KEM)", core + fp["plugins_minimal_set"] + fp["libcrypto"], SS_C),
             (f"everything installed ({fp['plugins_count']} plugins, libssl, libc)",
              core + fp["plugins_all"] + fp["libcrypto"] + fp["libssl"] + fp["musl_libc"] + fp["swanctl_binary"], SS_C)]
    fig, ax = plt.subplots(figsize=(8.5, 4.2))
    ys = list(range(len(items)))[::-1]
    for y, (lab, b, c) in zip(ys, items):
        ax.barh(y, b / 1e6, 0.6, color=c, edgecolor="white", linewidth=2)
        ax.annotate(f"{b / 1e6:.2f} MB", (max(b / 1e6, ESP32_APP / 1e6), y), xytext=(4, 0), textcoords="offset points",
                    va="center", color=TEXT, fontsize=9)
    ax.axvline(ESP32_APP / 1e6, color=BASE_C, linestyle="--", linewidth=1.5)
    ax.annotate("ESP32 app partition: 1.31 MB (whole program)", (ESP32_APP / 1e6, (ys[0] + ys[1]) / 2),
                xytext=(4, 0), textcoords="offset points", color=TEXT_2, fontsize=8, va="center")
    ax.set_yticks(ys, [i[0] for i in items])
    ax.set_xlim(0, items[-1][1] / 1e6 * 1.2)
    style(ax, xlabel="MB of code (x86-64 binaries for strongSwan)", grid_axis="x")
    finish(fig, ax, "strongSwan + OpenSSL does not fit the ESP32's flash",
           "Code needed vs. the 1.31 MB the whole ESP32 program may use. WireGuard costs 0.02 MB.",
           OUT / "fig2_code_size_vs_esp32.png")


def fig_memory(k, w):
    free = w["Heap free before WireGuard starts"]
    tun = w["Heap used by one tunnel (median)"]
    key_anon = "charon initiator, private memory (heap/stack, RssAnon), after 100 handshakes"
    key_rss = "charon initiator, resident memory (RSS), after 100 handshakes"
    anon = max(k[(key_anon, m)][0] for m in MODES if (key_anon, m) in k)
    rss = max(k[(key_rss, m)][0] for m in MODES if (key_rss, m) in k)
    items = [("WireGuard tunnel on the ESP32 (measured)", tun, WG_C),
             ("charon private memory (heap + stacks)", anon, SS_C),
             ("charon resident memory (incl. shared libs)", rss, SS_C)]
    fig, ax = plt.subplots(figsize=(8.5, 3.6))
    ys = list(range(len(items)))[::-1]
    for y, (lab, b, c) in zip(ys, items):
        ax.barh(y, b / 1024, 0.6, color=c, edgecolor="white", linewidth=2)
        ax.annotate(f"{b / 1024:,.0f} KB", (max(b / 1024, free / 1024), y), xytext=(4, 0), textcoords="offset points",
                    va="center", color=TEXT, fontsize=9)
    ax.axvline(free / 1024, color=BASE_C, linestyle="--", linewidth=1.5)
    ax.annotate(f"ESP32 free heap: {free / 1024:,.0f} KB", (free / 1024, (ys[0] + ys[1]) / 2),
                xytext=(4, 0), textcoords="offset points", color=TEXT_2, fontsize=8, va="center")
    ax.set_yticks(ys, [i[0] for i in items])
    ax.set_xlim(0, rss / 1024 * 1.2)
    style(ax, xlabel="KB of RAM", grid_axis="x")
    finish(fig, ax, "charon alone needs more RAM than the ESP32 has free",
           "Largest value over the 4 modes, after 100 handshakes (mean of 3 runs), vs. ESP32 heap measured in test 6.",
           OUT / "fig3_memory_vs_esp32.png")


def fig_time(k):
    fig, ax = plt.subplots(figsize=(8, 4.4))
    xs = list(range(len(MODES)))
    key = "IKE handshake on the wire (pcap), median"
    v = [k[(key, m)] for m in MODES]
    bars(ax, xs, [a for a, _ in v], [c for _, c in v], SS_C, 0.6, None, lambda x: f"{x:.1f} ms")
    ax.set_xticks(xs, [LABEL[m] for m in MODES])
    ax.set_ylim(0, max(a + c for a, c in v) * 1.25)
    style(ax, "ms (median per run)")
    finish(fig, ax, "IKE handshake time on a PC, by key exchange",
           "First IKE_SA_INIT to last IKE_AUTH reply, two containers on one x86 PC (no Wi-Fi). Mean of 3 runs ± 95 % CI.",
           OUT / "fig4_handshake_time_by_mode.png")


def fig_largest(k):
    fig, ax = plt.subplots(figsize=(8, 4.4))
    xs = list(range(len(MODES)))
    key = "Largest single handshake packet"
    v = [k[(key, m)][0] for m in MODES]
    bars(ax, xs, v, [0] * len(v), SS_C, 0.6, None, lambda x: f"{x:,.0f} B")
    ax.axhline(1500, color=BASE_C, linestyle="--", linewidth=1.5)
    ax.annotate("Ethernet / Wi-Fi MTU 1500 B", (-0.45, 1500), xytext=(0, 4),
                textcoords="offset points", color=TEXT_2, fontsize=8, ha="left")
    ax.set_xticks(xs, [LABEL[m] for m in MODES])
    ax.set_ylim(0, 1800)
    style(ax, "bytes (IP packet)")
    finish(fig, ax, "ML-KEM-768 alone pushes the first packet close to the MTU",
           "Largest packet in one handshake. Above 1500 B the packet is IP-fragmented (or needs IKE fragmentation).",
           OUT / "fig5_largest_packet_vs_mtu.png")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    k, w = kpis(), wg()
    fig_bytes(k, w)
    fig_flash(w)
    fig_memory(k, w)
    fig_time(k)
    fig_largest(k)


if __name__ == "__main__":
    main()
