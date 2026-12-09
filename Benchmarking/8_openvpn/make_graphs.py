#!/usr/bin/env python3
"""Graphs for the OpenVPN Docker benchmark (test 8). PNG, 200 dpi, results/graphs/.

Run after compare_openvpn.py (reads results/kpi_summary.csv, results/footprint.csv and our VPN's
reference numbers from ../tools/our_vpn_reference.py). Same look as tests 6 and 7 (helpers imported
from 6_wireguard/make_graphs.py): our VPN blue, OpenVPN orange, the ESP32's limits grey.
OpenVPN is compared with the ESP32 and our VPN only, not with the other existing VPNs.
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
OV_C = "#d9822b"                     # OpenVPN
OV_RAMP = ["#f2c08f", "#b5651d"]     # sent by client, sent by server
MODES = ["classical", "hybrid_mlkem768", "pq_mlkem768", "pq_mlkem512", "full_pq"]
LABEL = {"classical": "X25519\nEd25519", "hybrid_mlkem768": "X25519+\nML-KEM-768\nEd25519",
         "pq_mlkem768": "ML-KEM-768\nEd25519", "pq_mlkem512": "ML-KEM-512\nEd25519",
         "full_pq": "ML-KEM-512\nML-DSA-44"}
ESP32_APP = 1_310_720


def finish(fig, ax, title, subtitle, out):
    for t in ax.texts:
        t.set_bbox(dict(facecolor="white", edgecolor="none", pad=1.5))
    wg_graphs.finish(fig, ax, title, subtitle, out)


def read_kpi(path, keyed_by_mode=True):
    d = {}
    if path.exists():
        with open(path, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                if r.get("mean"):
                    v = (float(r["mean"]), float(r["ci95"]) if r.get("ci95") else 0.0)
                    d[(r["kpi"].strip(), r.get("mode", "")) if keyed_by_mode else r["kpi"].strip()] = v
    return d


def fig_bytes(k, ref):
    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    xs = list(range(len(MODES)))
    cl = [k.get(("sent by the client", m), (0, 0))[0] for m in MODES]
    sv = [k.get(("sent by the server", m), (0, 0))[0] for m in MODES]
    ax.bar(xs, cl, 0.6, color=OV_RAMP[0], edgecolor="white", linewidth=2, label="OpenVPN, sent by client")
    ax.bar(xs, sv, 0.6, bottom=cl, color=OV_RAMP[1], edgecolor="white", linewidth=2, label="OpenVPN, sent by server")
    tops = [a + b for a, b in zip(cl, sv)]
    if ref.get("our_vpn_classical_pc_ip_bytes"):
        ours = [ref["our_vpn_classical_pc_ip_bytes"], ref["our_vpn_pqc_pc_ip_bytes"]]
        our_lab, our_note = "Our VPN (all IP packets)", "Our VPN: all IP packets of its TCP handshake, same PC."
    else:
        ours = [ref["our_vpn_classical_handshake_bytes"], ref["our_vpn_pqc_handshake_bytes"]]
        our_lab, our_note = "Our VPN (TCP payload)", "Our VPN: classical measured on the ESP32, PQC = its 4 message sizes."
    oxs = [len(MODES), len(MODES) + 1]
    ax.bar(oxs, ours, 0.6, color=VPN_C, edgecolor="white", linewidth=2, label=our_lab)
    for xx, t in zip(xs + oxs, tops + ours):
        ax.annotate(f"{t:,.0f}", (xx, t), xytext=(0, 4), textcoords="offset points", ha="center", color=TEXT, fontsize=8)
    names = [LABEL[m] for m in MODES] + ["Our VPN\nX25519\nEd25519", "Our VPN\nML-KEM-512\nML-DSA-44"]
    ax.set_xticks(xs + oxs, names, fontsize=8)
    ax.set_ylim(0, max(tops + ours) * 1.15)
    style(ax, "bytes per handshake")
    ax.legend(frameon=False, fontsize=8, loc="upper left")
    finish(fig, ax, "Handshake size: OpenVPN's modes and our VPN",
           "OpenVPN: one connection, all IP packets, mean of 3×100. " + our_note,
           OUT / "fig1_handshake_bytes.png")


def fig_flash(ref):
    fp = {}
    with open(RES / "footprint.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            fp[r["item"]] = int(float(r["bytes"]))
    b = fp["openvpn_binary"]
    ssl = fp.get("lib:libssl.so.3", 0) + fp.get("lib:libcrypto.so.3", 0)
    other = sum(v for kk, v in fp.items() if kk.startswith("lib:") and kk not in ("lib:libssl.so.3", "lib:libcrypto.so.3"))
    items = [("Our VPN, classical: whole ESP32 firmware", ref["our_vpn_classical_firmware_compiled"], VPN_C),
             ("Our VPN, post-quantum: whole ESP32 firmware", ref["our_vpn_pqc_firmware_compiled"], VPN_C),
             ("openvpn binary alone", b, OV_C),
             ("+ OpenSSL libssl + libcrypto (ML-KEM, ML-DSA)", b + ssl, OV_C),
             ("+ LZO, LZ4, pkcs11-helper, libnl, libcap-ng", b + ssl + other, OV_C),
             ("+ musl libc", b + ssl + other + fp.get("musl_libc", 0), OV_C)]
    items = [i for i in items if i[1]]
    fig, ax = plt.subplots(figsize=(8.5, 4.4))
    ys = list(range(len(items)))[::-1]
    for y, (lab, v, c) in zip(ys, items):
        ax.barh(y, v / 1e6, 0.6, color=c, edgecolor="white", linewidth=2)
        ax.annotate(f"{v / 1e6:.2f} MB", (max(v / 1e6, ESP32_APP / 1e6), y), xytext=(4, 0), textcoords="offset points",
                    va="center", color=TEXT, fontsize=9)
    ax.axvline(ESP32_APP / 1e6, color=BASE_C, linestyle="--", linewidth=1.5)
    ax.annotate("ESP32 app partition: 1.31 MB (whole program)", (ESP32_APP / 1e6, (ys[1] + ys[2]) / 2),
                xytext=(4, 0), textcoords="offset points", color=TEXT_2, fontsize=8, va="center")
    ax.set_yticks(ys, [i[0] for i in items])
    ax.set_xlim(0, items[-1][1] / 1e6 * 1.2)
    style(ax, xlabel="MB of code (OpenVPN: x86-64 binaries)", grid_axis="x")
    finish(fig, ax, "OpenVPN + OpenSSL does not fit the ESP32's flash; our VPN does",
           "Code needed vs. the 1.31 MB the whole ESP32 program may use. Our VPN: the complete firmware, arduino-esp32 3.3.12.",
           OUT / "fig2_code_size_vs_esp32.png")


def fig_memory(k, ref):
    heap = ref["esp32_heap_total"]
    ka = "openvpn client, private memory (RssAnon), tunnel up, median"
    kr = "openvpn client, resident memory (RSS), tunnel up, median"
    ks = "openvpn server, private memory (RssAnon), after 100 connections"
    mx = lambda key: max(k[(key, m)][0] for m in MODES if (key, m) in k)
    items = [("Our VPN on the ESP32: whole program peak", ref["our_vpn_classical_heap_peak"], VPN_C),
             ("openvpn client, private memory (heap + stack)", mx(ka), OV_C),
             ("openvpn server, private memory", mx(ks), OV_C),
             ("openvpn client, resident memory (incl. shared libs)", mx(kr), OV_C)]
    fig, ax = plt.subplots(figsize=(8.5, 3.9))
    ys = list(range(len(items)))[::-1]
    for y, (lab, v, c) in zip(ys, items):
        ax.barh(y, v / 1024, 0.6, color=c, edgecolor="white", linewidth=2)
        ax.annotate(f"{v / 1024:,.0f} KB", (max(v / 1024, heap / 1024), y), xytext=(4, 0), textcoords="offset points",
                    va="center", color=TEXT, fontsize=9)
    ax.axvline(heap / 1024, color=BASE_C, linestyle="--", linewidth=1.5)
    ax.annotate(f"ESP32 heap in total: {heap / 1024:,.0f} KB", (heap / 1024, (ys[0] + ys[1]) / 2),
                xytext=(4, 0), textcoords="offset points", color=TEXT_2, fontsize=8, va="center")
    ax.set_yticks(ys, [i[0] for i in items])
    ax.set_xlim(0, max(i[1] for i in items) / 1024 * 1.2)
    style(ax, xlabel="KB of RAM", grid_axis="x")
    finish(fig, ax, "OpenVPN needs several times the ESP32's whole heap",
           "OpenVPN: largest of the 5 modes, mean of 3 runs. Our VPN (classical) and the heap: ESP32, test 4.",
           OUT / "fig3_memory_vs_esp32.png")


def fig_time(k, ref):
    fig, ax = plt.subplots(figsize=(9.5, 4.6))
    xs = list(range(len(MODES)))
    v = [k[("Handshake on the wire (pcap), median", m)] for m in MODES]
    bars(ax, xs, [a for a, _ in v], [c for _, c in v], OV_C, 0.6, None, lambda x: f"{x:.1f} ms")
    ours = [(ref["our_vpn_classical_pc_handshake_ms"], ref["our_vpn_classical_pc_handshake_ci"] or 0),
            (ref["our_vpn_pqc_pc_handshake_ms"], ref["our_vpn_pqc_pc_handshake_ci"] or 0)]
    oxs = [len(MODES), len(MODES) + 1]
    if ours[0][0]:
        bars(ax, oxs, [a for a, _ in ours], [c for _, c in ours], VPN_C, 0.6, None, lambda x: f"{x:.1f} ms")
    else:
        ours, oxs = [], []
    names = [LABEL[m] for m in MODES] + (["Our VPN\nX25519\nEd25519", "Our VPN\nML-KEM-512\nML-DSA-44"] if oxs else [])
    ax.set_xticks(xs + oxs, names, fontsize=8)
    ax.set_ylim(0, max(a + c for a, c in v + ours) * 1.25)
    style(ax, "ms (median per run)")
    finish(fig, ax, "Handshake time on the same PC: OpenVPN's modes and our VPN",
           "One x86 PC, Linux, no Wi-Fi (Docker containers; ours in WSL2). OpenVPN: first to last control packet (pcap); our VPN: TCP connect to final tag.",
           OUT / "fig4_handshake_time_by_mode.png")


def fig_packets(k, ref):
    fig, ax = plt.subplots(figsize=(9.5, 4.4))
    xs = list(range(len(MODES)))
    parts = (("  control packets from client", "control, client", OV_RAMP[0]),
             ("  control packets from server", "control, server", OV_RAMP[1]),
             ("  ACK-only packets", "ACK only", "#e8dccf"))
    bottoms = [0] * len(MODES)
    for key, lab, col in parts:
        vals = [k.get((key.strip(), m), (0, 0))[0] for m in MODES]
        ax.bar(xs, vals, 0.6, bottom=bottoms, color=col, edgecolor="white", linewidth=2, label=lab)
        bottoms = [b + v for b, v in zip(bottoms, vals)]
    names = [LABEL[m] for m in MODES]
    note = " Our VPN: 4 messages."
    if ref.get("our_vpn_classical_pc_packets"):
        oxs = [len(MODES), len(MODES) + 1]
        tot = [ref["our_vpn_classical_pc_packets"], ref["our_vpn_pqc_pc_packets"]]
        ax.bar(oxs, tot, 0.6, color=VPN_C, edgecolor="white", linewidth=2, label="our VPN, all TCP packets")
        xs, bottoms = xs + oxs, bottoms + tot
        names += ["Our VPN\nX25519\nEd25519", "Our VPN\nML-KEM-512\nML-DSA-44"]
        note = " Our VPN: 4 messages over TCP, all packets incl. SYN and ACKs, same PC."
    for x, t in zip(xs, bottoms):
        ax.annotate(f"{t:.0f}", (x, t), xytext=(0, 4), textcoords="offset points", ha="center", color=TEXT, fontsize=9)
    ax.set_xticks(xs, names, fontsize=8)
    ax.set_ylim(0, max(bottoms) * 1.18)
    style(ax, "packets per connection")
    ax.legend(frameon=False, fontsize=8, loc="upper left")
    finish(fig, ax, "ML-DSA-44 certificates triple the handshake packets",
           "OpenVPN cuts TLS data into ≤1250 B control packets (no IP fragments); each needs an ACK." + note,
           OUT / "fig5_handshake_packets.png")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    k = read_kpi(RES / "kpi_summary.csv")
    ref = reference()
    fig_bytes(k, ref)
    fig_flash(ref)
    fig_memory(k, ref)
    fig_time(k, ref)
    fig_packets(k, ref)
    print(f"graphs -> {OUT}")


if __name__ == "__main__":
    main()
