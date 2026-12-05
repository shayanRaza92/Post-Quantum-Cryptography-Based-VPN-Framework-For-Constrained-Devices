#!/usr/bin/env python3
"""
Graphs for the WireGuard benchmark. One finding per figure, PNG at 200 dpi, for the report.

Run from 6_wireguard (only --wg is required; figures that need a missing input are skipped):
    ../../.venv/bin/python make_graphs.py \
        --wg results/wg/esp32_wg_run{1,2,3}.csv \
        --pcap results/wg/wg_run{1,2,3}_pcap.csv \
        --vpn ../4_whole_vpn/results/classical/esp32_results_run{1,2,3}.csv \
        --tls ../5_tls_vs_vpn/results/classical/esp32_tls_run1.csv

With several runs a bar is the mean over the runs and the black tick is the 95% confidence interval.
The heap-per-reconnect figure reads the HEAP lines from the .log next to the first --wg CSV.

Colours: WireGuard, our VPN and TLS keep one colour each in every figure (checked for colour-blind
separation). "No VPN" and published reference sizes are neutral grey: they are baselines, not rivals.
"""
import argparse
import csv
import math
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
WG_C, VPN_C, TLS_C, BASE_C = "#00b894", "#257de0", "#f47230", "#9c9c9c"
TEXT, TEXT_2, GRID = "#191919", "#666666", "#e6e6e6"
T95 = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}
WG_MTU, MLKEM512_PK, MLKEM512_CT, MLDSA44_SIG, MCELIECE460896_PK = 1420, 800, 768, 2420, 524160


def load(path):
    with open(path) as f:
        return {(r["id"], r["metric"]): r for r in csv.DictReader(f)}


def agg(runs, pid, metric, col="median"):
    """(mean over runs, 95% CI half-width or 0) or (None, 0) if missing"""
    v = [float(r[(pid, metric)][col]) for r in runs if (pid, metric) in r and int(float(r[(pid, metric)]["n"])) > 0]
    if not v:
        return None, 0
    ci = T95.get(len(v), 1.96) * statistics.stdev(v) / math.sqrt(len(v)) if len(v) > 1 else 0
    return statistics.mean(v), ci


def style(ax, ylabel=None, xlabel=None, grid_axis="y"):
    if ylabel:
        ax.set_ylabel(ylabel, color=TEXT_2)
    if xlabel:
        ax.set_xlabel(xlabel, color=TEXT_2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.spines[["left", "bottom"]].set_color("#bbbbbb")
    ax.tick_params(colors=TEXT_2)
    (ax.yaxis if grid_axis == "y" else ax.xaxis).grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def finish(fig, ax, title, subtitle, out):
    # Title and subtitle are anchored to the figure, not the axes, so long axis labels cannot push them off the edge
    fig.text(0.015, 0.975, title, color=TEXT, fontsize=12, fontweight="bold", va="top", ha="left")
    fig.text(0.015, 0.915, subtitle, color=TEXT_2, fontsize=9, va="top", ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.87))
    fig.savefig(out, dpi=200)
    plt.close(fig)
    print("  ", out)


def bars(ax, xs, vals, cis, color, width, label, fmt):
    b = ax.bar(xs, vals, width, color=color, edgecolor="white", linewidth=2, label=label)
    for rect, v, ci in zip(b, vals, cis):
        x = rect.get_x() + rect.get_width() / 2
        if ci:
            ax.plot([x, x], [v - ci, v + ci], color=TEXT, linewidth=1)
        ax.annotate(fmt(v), (x, v + (ci or 0)), xytext=(0, 4), textcoords="offset points",
                    ha="center", va="bottom", color=TEXT, fontsize=9)
    return b


def paired(ax, groups, base, wg, fmt, base_label="No VPN", wg_label="WireGuard"):
    w = 0.36
    x = list(range(len(groups)))
    bars(ax, [i - w / 2 for i in x], [v[0] for v in base], [v[1] for v in base], BASE_C, w, base_label, fmt)
    bars(ax, [i + w / 2 for i in x], [v[0] for v in wg], [v[1] for v in wg], WG_C, w, wg_label, fmt)
    ax.set_xticks(x, groups)
    top = max(v[0] + v[1] for v in base + wg)
    ax.set_ylim(0, top * 1.22)
    ax.legend(frameon=False, loc="upper left", labelcolor=TEXT, ncols=2)


def heap_lines(log_path):
    rows = []
    if log_path.exists():
        for line in log_path.read_text(errors="replace").splitlines():
            p = line.split(",")
            if len(p) == 5 and p[0] == "HEAP" and p[1].isdigit():
                rows.append((int(p[1]), int(p[2]), int(p[3]), int(p[4])))
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wg", nargs="+", required=True, type=Path)
    ap.add_argument("--pcap", nargs="*", default=[], type=Path)
    ap.add_argument("--vpn", nargs="*", default=[], type=Path)
    ap.add_argument("--tls", nargs="*", default=[], type=Path)
    ap.add_argument("--out", type=Path, default=HERE / "results/graphs")
    a = ap.parse_args()
    wg, pc = [load(p) for p in a.wg], [load(p) for p in a.pcap]
    vpn, tls = [load(p) for p in a.vpn], [load(p) for p in a.tls]
    a.out.mkdir(parents=True, exist_ok=True)
    n = f"{len(wg)} run{'s' if len(wg) > 1 else ''}"
    print("Writing graphs:")

    # 1. Round-trip time with and without WireGuard
    groups, base, tun = [], [], []
    for proto in ("udp", "tcp"):
        for size in ("64B", "1023B"):
            d, w = agg(wg, "T3", f"rtt_{proto}_direct_{size}"), agg(wg, "T3", f"rtt_{proto}_wireguard_{size}")
            if d[0] is not None and w[0] is not None:
                groups.append(f"{proto.upper()}, {size.replace('B', ' B')}")
                base.append(d)
                tun.append(w)
    if groups:
        fig, ax = plt.subplots(figsize=(7.2, 4.4))
        paired(ax, groups, base, tun, lambda v: f"{v:.1f}")
        style(ax, "Round-trip time, median (ms)")
        finish(fig, ax, "Round-trip time with and without WireGuard",
               f"Same ESP32 and Wi-Fi, measured alternately, 200 round trips per bar per run ({n})",
               a.out / "fig1_rtt_with_without_wireguard.png")

    # 2. Throughput, one panel per test, one group per run. Runs are shown separately (not averaged)
    #    because the hotspot's speed changed between runs; within a run both paths were measured side by side.
    panels = [(label, md, mw) for label, md, mw in
              (("TCP upload", "tcp_goodput_direct", "tcp_goodput_wireguard"),
               ("UDP delivered", "udp_delivered_direct", "udp_delivered_wireguard"))
              if all(("T4", md) in r and ("T4", mw) in r for r in wg)]
    if panels:
        fig, axes = plt.subplots(1, len(panels), figsize=(4.6 * len(panels) + 0.6, 4.4))
        axes = [axes] if len(panels) == 1 else list(axes)
        runs = [f"Run {i + 1}" for i in range(len(wg))]
        for ax, (label, md, mw) in zip(axes, panels):
            base = [(float(r[("T4", md)]["median"]), 0) for r in wg]
            tun = [(float(r[("T4", mw)]["median"]), 0) for r in wg]
            paired(ax, runs, base, tun, lambda v: f"{v:,.0f}")
            style(ax, "kbit/s, median of 5" if ax is axes[0] else None)
            ax.text(0, 1.01, label, transform=ax.transAxes, color=TEXT, fontsize=10, fontweight="bold", va="bottom")
            if ax is not axes[0]:
                ax.get_legend().remove()
        finish(fig, axes[0], "Throughput with and without WireGuard, run by run",
               "Each pair measured side by side in one run. The hotspot's speed changed between runs",
               a.out / "fig2_throughput_with_without_wireguard.png")

    # 3. Handshake bytes: WireGuard vs our VPN vs TLS
    items = []
    wgb = agg(pc, "P1", "handshake_bytes_on_wire", "mean")
    items.append(("WireGuard", wgb[0] if wgb[0] is not None else 240, WG_C))
    note = "WireGuard: from the capture" if wgb[0] is not None else "WireGuard: protocol size (148 + 92 B), no capture given"
    v = agg(vpn, "B2", "handshake_bytes_on_wire", "mean")[0]
    if v is not None:
        items.append(("Our VPN", v, VPN_C))
    t = agg(tls, "T2", "handshake_bytes_on_wire", "mean")[0]
    if t is not None:
        items.append(("Mutual TLS 1.3", t, TLS_C))
    if len(items) > 1:
        fig, ax = plt.subplots(figsize=(6.4, 4.3))
        bars(ax, [i[0] for i in items], [i[1] for i in items], [0] * len(items), [i[2] for i in items], 0.5, None,
             lambda v: f"{v:,.0f} B")
        style(ax, "Bytes per handshake (protocol payload)")
        ax.set_ylim(0, max(i[1] for i in items) * 1.18)
        finish(fig, ax, "Handshake size: WireGuard vs our VPN vs TLS (classical)",
               note + ". VPN and TLS also need a TCP connection first", a.out / "fig3_handshake_bytes.png")

    # 4. What it takes to get a tunnel up on the ESP32 (one measure per bar)
    items = []
    for label, runs, pid, metric, col in (("Get the time (NTP)", wg, "T0", "ntp_clock_sync_time", "mean"),
                                          ("Tunnel up (wg.begin to\nfirst packet back)", wg, "T2", "tunnel_up_time", "median"),
                                          ("Handshake on the wire\n(laptop capture)", pc, "P1", "handshake_on_wire_time", "median"),
                                          ("One X25519 on the ESP32", wg, "T1", "x25519_shared_secret", "median")):
        m, ci = agg(runs, pid, metric, col)
        if m is not None:
            items.append((label, m, ci))
    if items:
        fig, ax = plt.subplots(figsize=(7.2, 4.0))
        y = list(range(len(items)))[::-1]
        b = ax.barh(y, [i[1] for i in items], 0.55, color=WG_C, edgecolor="white", linewidth=2)
        for rect, (_, m, ci) in zip(b, items):
            if ci:
                ax.plot([m - ci, m + ci], [rect.get_y() + rect.get_height() / 2] * 2, color=TEXT, linewidth=1)
            ax.annotate(f"{m:,.1f} ms", (m + ci, rect.get_y() + rect.get_height() / 2), xytext=(4, 0),
                        textcoords="offset points", va="center", color=TEXT, fontsize=9)
        ax.set_yticks(y, [i[0] for i in items])
        ax.set_xlim(0, max(i[1] + i[2] for i in items) * 1.25)
        style(ax, xlabel="Time (ms)", grid_axis="x")
        finish(fig, ax, "What it takes to bring a WireGuard tunnel up",
               f"Medians ({n}); the clock must be set before the first handshake", a.out / "fig4_tunnel_setup.png")

    # 5. Heap after every reconnect (does wg.end() give the memory back?)
    rows = heap_lines(a.wg[0].with_suffix(".log"))
    if rows:
        fig, ax = plt.subplots(figsize=(7.2, 4.0))
        ax.plot([r[0] for r in rows], [r[3] / 1024 for r in rows], color=WG_C, linewidth=2, label="Free after wg.end()")
        up = [(r[0], r[2] / 1024) for r in rows if r[2]]
        ax.plot([u[0] for u in up], [u[1] for u in up], color=BASE_C, linewidth=2, label="Free with the tunnel up")
        allv = [r[3] / 1024 for r in rows] + [u[1] for u in up]
        lo, hi = min(allv), max(allv)
        ax.set_ylim(lo - 8, hi + 4)   # a fixed margin, so a flat line looks flat (not zoomed to the noise)
        ax.legend(frameon=False, loc="lower right", labelcolor=TEXT)
        style(ax, "Free heap (KB)", "Tunnel set-up number")
        finish(fig, ax, "Free heap over 100 tunnel set-ups and tear-downs",
               f"A falling line means memory is not given back on every reconnect ({a.wg[0].stem})",
               a.out / "fig5_heap_per_reconnect.png")

    # 6. Memory: what each option needs vs the ESP32's whole heap
    heap_total = agg(wg, "T7", "heap_total", "mean")[0]
    items = [("WireGuard (measured,\nwhole program peak)", agg(wg, "T7", "heap_peak_used", "mean")[0], WG_C, None)]
    if vpn:
        items.append(("Our VPN (measured,\nwhole program peak)", agg(vpn, "B7", "heap_peak_used", "mean")[0], VPN_C, None))
    if tls:
        items.append(("Mutual TLS 1.3 (measured,\nwhole program peak)", agg(tls, "T7", "heap_peak_used", "mean")[0], TLS_C, None))
    items.append(("Rosenpass PQ WireGuard:\none McEliece-460896 public key", MCELIECE460896_PK, "white", BASE_C))
    items = [i for i in items if i[1] is not None]
    if heap_total:
        fig, ax = plt.subplots(figsize=(7.6, 4.4))
        y = list(range(len(items)))[::-1]
        for yy, (label, v, c, hatch_c) in zip(y, items):
            ax.barh(yy, v / 1024, 0.55, color=c, edgecolor=hatch_c or "white", hatch="///" if hatch_c else None,
                    linewidth=1 if hatch_c else 2)
            ax.annotate(f"{v / 1024:,.0f} KB", (v / 1024, yy), xytext=(4, 0), textcoords="offset points",
                        va="center", color=TEXT, fontsize=9)
        ax.axvline(heap_total / 1024, color=TEXT, linewidth=1.5, linestyle="--")
        ax.annotate(f"ESP32 heap in total: {heap_total / 1024:,.0f} KB", (heap_total / 1024, max(y) + 0.45),
                    xytext=(4, 0), textcoords="offset points", color=TEXT, fontsize=9, va="center")
        ax.set_yticks(y, [i[0] for i in items])
        ax.set_xlim(0, max(MCELIECE460896_PK, heap_total) / 1024 * 1.18)
        style(ax, xlabel="Memory (KB)", grid_axis="x")
        finish(fig, ax, "A post-quantum WireGuard key alone is bigger than the ESP32's heap",
               "Coloured: measured on this ESP32. Hatched: published key size, not measured",
               a.out / "fig6_memory_feasibility.png")

    # 7. Post-quantum handshake pieces vs one WireGuard packet
    items = [("WireGuard\nmessage 1", 148), ("ML-KEM-512\npublic key + ciphertext", MLKEM512_PK + MLKEM512_CT),
             ("ML-DSA-44\nsignature", MLDSA44_SIG)]
    fig, ax = plt.subplots(figsize=(6.6, 4.3))
    bars(ax, [i[0] for i in items], [i[1] for i in items], [0] * 3, BASE_C, 0.5, None, lambda v: f"{v:,.0f} B")
    ax.axhline(WG_MTU, color=TEXT, linewidth=1.5, linestyle="--", zorder=3)
    ax.text(0.02, WG_MTU + 40, f"Packet limit\n{WG_MTU:,} B (MTU)", transform=ax.get_yaxis_transform(),
            color=TEXT, fontsize=9, va="bottom", zorder=4)
    style(ax, "Bytes")
    ax.set_ylim(0, MLDSA44_SIG * 1.2)
    finish(fig, ax, "Post-quantum keys and signatures do not fit one WireGuard packet",
           "Published sizes (FIPS 203, FIPS 204). WireGuard sends each handshake message in one UDP packet",
           a.out / "fig7_pq_sizes_vs_wireguard_packet.png")


if __name__ == "__main__":
    main()
