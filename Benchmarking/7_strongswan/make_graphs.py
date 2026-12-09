#!/usr/bin/env python3
"""Graphs for the strongSwan Docker benchmark (test 7). PNG, 200 dpi, results/graphs/.

Run after compare_strongswan.py (reads results/kpi_summary.csv, results/footprint.csv
and our VPN's reference numbers from ../tools/our_vpn_reference.py). Same look as test 6
(helpers are imported from 6_wireguard/make_graphs.py); our VPN keeps its test-6 blue,
strongSwan is purple, the ESP32's limits are grey. strongSwan is compared with the ESP32
and our VPN only, not with the other existing VPNs.
"""
import csv
import importlib.util
import sys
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
VPN_C, BASE_C, TEXT, TEXT_2 = wg_graphs.VPN_C, wg_graphs.BASE_C, wg_graphs.TEXT, wg_graphs.TEXT_2
sys.path.insert(0, str(HERE.parent / "tools"))
from our_vpn_reference import reference  # noqa: E402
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


def our_bytes(ref):
    """Our VPN's handshake bytes counted like strongSwan's (whole IP packets, PC capture) when available,
    else the TCP payload (classical measured on the ESP32, PQC from the message sizes)."""
    if ref.get("our_vpn_classical_pc_ip_bytes"):
        return ([ref["our_vpn_classical_pc_ip_bytes"], ref["our_vpn_pqc_pc_ip_bytes"]], "Our VPN (all IP packets)",
                "Our VPN: all IP packets of its TCP handshake, captured the same way on the same PC.")
    return ([ref["our_vpn_classical_handshake_bytes"], ref["our_vpn_pqc_handshake_bytes"]], "Our VPN (TCP payload)",
            "Our VPN: classical measured on the ESP32, PQC = its 4 message sizes.")


def fig_bytes(k, ref):
    fig, ax = plt.subplots(figsize=(9, 4.8))
    names = [LABEL[m] for m in MODES] + ["Our VPN\nclassical", "Our VPN\npost-quantum"]
    xs = list(range(len(names)))
    parts = (("IKE_SA_INIT bytes", "IKE_SA_INIT"), ("IKE_INTERMEDIATE bytes", "IKE_INTERMEDIATE"),
             ("IKE_AUTH bytes (Ed25519 certs + AUTH)", "IKE_AUTH"))
    bottoms = [0] * len(MODES)
    for (key, lab), col in zip(parts, SS_RAMP):
        vals = [k.get((key, m), (0, 0))[0] for m in MODES]
        ax.bar(xs[:len(MODES)], vals, 0.6, bottom=bottoms, color=col, edgecolor="white", linewidth=2,
               label=f"strongSwan {lab}")
        bottoms = [b + v for b, v in zip(bottoms, vals)]
    ours, our_lab, our_note = our_bytes(ref)
    ax.bar(xs[len(MODES):], ours, 0.6, color=VPN_C, edgecolor="white", linewidth=2, label=our_lab)
    for x, t in zip(xs, bottoms + ours):
        ax.annotate(f"{t:,.0f}", (x, t), xytext=(0, 4), textcoords="offset points",
                    ha="center", color=TEXT, fontsize=9)
    ax.set_xticks(xs, names, fontsize=8)
    ax.set_ylim(0, max(bottoms + ours) * 1.18)
    style(ax, "bytes per handshake")
    ax.legend(frameon=False, fontsize=8, loc="upper left")
    finish(fig, ax, "Handshake size: strongSwan's IKEv2 modes and our VPN",
           "strongSwan: all IP packets per handshake, mean of 3×100. " + our_note,
           OUT / "fig1_handshake_bytes.png")


def fig_flash(ref):
    fp = {}
    with open(RES / "footprint.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            fp[r["item"]] = int(float(r["bytes"]))
    core = fp["charon_binary"] + fp["libcharon"] + fp["libstrongswan"]
    items = [("Our VPN, classical: whole ESP32 firmware", ref["our_vpn_classical_firmware_compiled"], VPN_C),
             ("Our VPN, post-quantum: whole ESP32 firmware", ref["our_vpn_pqc_firmware_compiled"], VPN_C),
             ("strongSwan core (charon + 2 libs)", core, SS_C),
             ("+ 11 plugins needed for this test", core + fp["plugins_minimal_set"], SS_C),
             ("+ OpenSSL libcrypto (ML-KEM)", core + fp["plugins_minimal_set"] + fp["libcrypto"], SS_C),
             (f"everything installed ({fp['plugins_count']} plugins, libssl, libc)",
              core + fp["plugins_all"] + fp["libcrypto"] + fp["libssl"] + fp["musl_libc"] + fp["swanctl_binary"], SS_C)]
    items = [i for i in items if i[1]]
    fig, ax = plt.subplots(figsize=(8.5, 4.4))
    ys = list(range(len(items)))[::-1]
    for y, (lab, b, c) in zip(ys, items):
        ax.barh(y, b / 1e6, 0.6, color=c, edgecolor="white", linewidth=2)
        ax.annotate(f"{b / 1e6:.2f} MB", (max(b / 1e6, ESP32_APP / 1e6), y), xytext=(4, 0), textcoords="offset points",
                    va="center", color=TEXT, fontsize=9)
    ax.axvline(ESP32_APP / 1e6, color=BASE_C, linestyle="--", linewidth=1.5)
    ax.annotate("ESP32 app partition: 1.31 MB (whole program)", (ESP32_APP / 1e6, (ys[1] + ys[2]) / 2),
                xytext=(4, 0), textcoords="offset points", color=TEXT_2, fontsize=8, va="center")
    ax.set_yticks(ys, [i[0] for i in items])
    ax.set_xlim(0, items[-1][1] / 1e6 * 1.2)
    style(ax, xlabel="MB of code (strongSwan: x86-64 binaries)", grid_axis="x")
    finish(fig, ax, "strongSwan + OpenSSL does not fit the ESP32's flash; our VPN does",
           "Code needed vs. the 1.31 MB the whole ESP32 program may use. Our VPN: the complete firmware, arduino-esp32 3.3.12.",
           OUT / "fig2_code_size_vs_esp32.png")


def fig_memory(k, ref):
    heap = ref["esp32_heap_total"]
    key_anon = "charon initiator, private memory (heap/stack, RssAnon), after 100 handshakes"
    key_rss = "charon initiator, resident memory (RSS), after 100 handshakes"
    anon = max(k[(key_anon, m)][0] for m in MODES if (key_anon, m) in k)
    rss = max(k[(key_rss, m)][0] for m in MODES if (key_rss, m) in k)
    items = [("Our VPN on the ESP32: whole program peak", ref["our_vpn_classical_heap_peak"], VPN_C),
             ("charon private memory (heap + stacks)", anon, SS_C),
             ("charon resident memory (incl. shared libs)", rss, SS_C)]
    fig, ax = plt.subplots(figsize=(8.5, 3.6))
    ys = list(range(len(items)))[::-1]
    for y, (lab, b, c) in zip(ys, items):
        ax.barh(y, b / 1024, 0.6, color=c, edgecolor="white", linewidth=2)
        ax.annotate(f"{b / 1024:,.0f} KB", (max(b / 1024, heap / 1024), y), xytext=(4, 0), textcoords="offset points",
                    va="center", color=TEXT, fontsize=9)
    ax.axvline(heap / 1024, color=BASE_C, linestyle="--", linewidth=1.5)
    ax.annotate(f"ESP32 heap in total: {heap / 1024:,.0f} KB", (heap / 1024, (ys[0] + ys[1]) / 2),
                xytext=(4, 0), textcoords="offset points", color=TEXT_2, fontsize=8, va="center")
    ax.set_yticks(ys, [i[0] for i in items])
    ax.set_xlim(0, rss / 1024 * 1.2)
    style(ax, xlabel="KB of RAM", grid_axis="x")
    finish(fig, ax, "charon alone needs several times the ESP32's whole heap",
           "strongSwan: largest of the 4 modes after 100 handshakes, mean of 3 runs. "
           "Our VPN (classical) and the heap: ESP32, test 4.",
           OUT / "fig3_memory_vs_esp32.png")


def fig_time(k, ref):
    fig, ax = plt.subplots(figsize=(9, 4.6))
    xs = list(range(len(MODES)))
    key = "IKE handshake on the wire (pcap), median"
    v = [k[(key, m)] for m in MODES]
    bars(ax, xs, [a for a, _ in v], [c for _, c in v], SS_C, 0.6, None, lambda x: f"{x:.1f} ms")
    ours = [(ref["our_vpn_classical_pc_handshake_ms"], ref["our_vpn_classical_pc_handshake_ci"] or 0),
            (ref["our_vpn_pqc_pc_handshake_ms"], ref["our_vpn_pqc_pc_handshake_ci"] or 0)]
    oxs = [len(MODES), len(MODES) + 1]
    if ours[0][0]:
        bars(ax, oxs, [a for a, _ in ours], [c for _, c in ours], VPN_C, 0.6, None, lambda x: f"{x:.1f} ms")
    else:
        ours, oxs = [], []
    names = [LABEL[m] for m in MODES] + (["Our VPN\nclassical", "Our VPN\npost-quantum"] if oxs else [])
    ax.set_xticks(xs + oxs, names, fontsize=8)
    ax.set_ylim(0, max(a + c for a, c in v + ours) * 1.25)
    style(ax, "ms (median per run)")
    finish(fig, ax, "Handshake time on the same PC: strongSwan's modes and our VPN",
           "One x86 PC, Linux, no Wi-Fi (Docker containers; ours in WSL2). strongSwan: first to last IKE packet (pcap); our VPN: TCP connect to final tag.",
           OUT / "fig4_handshake_time_by_mode.png")


def fig_largest(k, ref):
    fig, ax = plt.subplots(figsize=(9, 4.4))
    xs = list(range(len(MODES)))
    key = "Largest single handshake packet"
    v = [k[(key, m)][0] for m in MODES]
    bars(ax, xs, v, [0] * len(v), SS_C, 0.6, None, lambda x: f"{x:,.0f} B")
    names = [LABEL[m] for m in MODES]
    note = ""
    if ref.get("our_vpn_classical_pc_largest_packet"):
        ours = [ref["our_vpn_classical_pc_largest_packet"], ref["our_vpn_pqc_pc_largest_packet"]]
        oxs = [len(MODES), len(MODES) + 1]
        bars(ax, oxs, ours, [0, 0], VPN_C, 0.6, None, lambda x: f"{x:,.0f} B")
        xs, names = xs + oxs, names + ["Our VPN\nclassical", "Our VPN\npost-quantum"]
        note = " Our VPN sends its messages over TCP, which splits them into packets of at most the MTU."
    ax.axhline(1500, color=BASE_C, linestyle="--", linewidth=1.5)
    ax.annotate("Ethernet / Wi-Fi MTU 1500 B", (-0.45, 1500), xytext=(0, 4),
                textcoords="offset points", color=TEXT_2, fontsize=8, ha="left")
    ax.set_xticks(xs, names, fontsize=8)
    ax.set_ylim(0, 1800)
    style(ax, "bytes (IP packet)")
    finish(fig, ax, "ML-KEM-768 alone pushes the first packet close to the MTU",
           "Largest packet in one handshake. Above 1500 B the packet is IP-fragmented (or needs IKE fragmentation)."
           + note,
           OUT / "fig5_largest_packet_vs_mtu.png")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    k, ref = kpis(), reference()
    fig_bytes(k, ref)
    fig_flash(ref)
    fig_memory(k, ref)
    fig_time(k, ref)
    fig_largest(k, ref)


if __name__ == "__main__":
    main()
