#!/usr/bin/env python3
"""Sequence diagrams for Step 4 (drone authentication), with numbers from Steps 1-3.

    python3 tools/draw_sequence_diagrams.py

Writes to results/e4/figures/ (PDF for the paper, PNG for viewing):
  fig8_seq_authentication   the challenge-response protocol of Step 3 (steps only; the measured
                            times and sizes are in the paper's tables, not in the figure)
  fig9_seq_packets          one real authentication as real MAVLink 2 V2_EXTENSION packets:
                            Ed25519 (1 packet) vs ML-DSA-44 (11 packets), times from the Wireshark
                            recording of run link_20261128_004020
  fig10_seq_mission         where authentication fits in a drone mission

fig8 and fig9 are drawn at IEEE column width (3.5 in), so their text prints at 7-9 pt.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "e4" / "figures"
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"
BLUE, ORANGE, SOFT = "#2a78d6", "#eb6834", "#f3f2ee"
BAND = "#faf9f6"                                # phase band colour
BG = dict(fc=BAND, ec="none", pad=0.6)          # text background, hides the lifelines behind it

plt.rcParams.update({"font.size": 8, "pdf.fonttype": 42, "savefig.dpi": 300, "savefig.bbox": "tight"})


class Diagram:
    """Minimal sequence-diagram drawer: lanes (lifelines), arrows, notes, phase bands."""

    def __init__(self, width, height, lanes, top=1.0):
        self.fig, self.ax = plt.subplots(figsize=(width, height))
        self.ax.set_xlim(0, width)
        self.ax.set_ylim(-height, 0)
        self.ax.axis("off")
        self.lanes = lanes                      # name -> x
        self.height = height
        for name, x in lanes.items():
            bw = max(1.7, 0.085 * len(name) + 0.3)     # box wide enough for the name
            self.ax.add_patch(FancyBboxPatch((x - bw / 2, -top + 0.12), bw, 0.5, boxstyle="round,pad=0.02",
                                             fc=SOFT, ec=INK2, lw=0.8))
            self.ax.text(x, -top + 0.37, name, ha="center", va="center", fontsize=8, weight="bold", color=INK)
            self.ax.plot([x, x], [-top + 0.12, -height + 0.15], color=INK2, lw=0.7, ls=(0, (4, 3)), zorder=0)

    def phase(self, y0, y1, label):
        xs = list(self.lanes.values())
        self.ax.add_patch(plt.Rectangle((0.05, y1), self.ax.get_xlim()[1] - 0.1, y0 - y1, fc=BAND,
                                        ec=GRID, lw=0.8, zorder=-1))
        self.ax.text(0.12, y0 - 0.08, label, ha="left", va="top", fontsize=7, style="italic", color=INK2, bbox=BG)

    def arrow(self, src, dst, y, title, detail=None, color=INK, dashed=False, lw=1.1, title_size=7.5):
        x0, x1 = self.lanes[src], self.lanes[dst]
        self.ax.annotate("", xy=(x1, y), xytext=(x0, y),
                         arrowprops=dict(arrowstyle="-|>", color=color, lw=lw, shrinkA=0, shrinkB=0,
                                         ls=(0, (4, 2)) if dashed else "-"))
        xm = (x0 + x1) / 2
        self.ax.text(xm, y + 0.05, title, ha="center", va="bottom", fontsize=title_size, weight="bold", color=INK,
                     bbox=BG)
        if detail:
            self.ax.text(xm, y - 0.06, detail, ha="center", va="top", fontsize=6.5, color=INK2, linespacing=1.3,
                         bbox=BG)

    def note(self, lane, y, text, width=2.6, side="center", color=SOFT, edge=INK2):
        x = self.lanes[lane]
        lines = text.count("\n") + 1
        h = 0.16 * lines + 0.12
        x0 = {"center": x - width / 2, "right": x + 0.1, "left": x - width - 0.1}[side]
        self.ax.add_patch(FancyBboxPatch((x0, y - h), width, h, boxstyle="round,pad=0.02", fc=color, ec=edge, lw=0.7))
        self.ax.text(x0 + 0.08, y - 0.07, text, ha="left", va="top", fontsize=6.5, color=INK, linespacing=1.3)
        return y - h

    def save(self, stem):
        OUT.mkdir(parents=True, exist_ok=True)
        self.fig.savefig(OUT / f"{stem}.pdf")
        self.fig.savefig(OUT / f"{stem}.png")
        plt.close(self.fig)


def _lanes(ax, xs, names, top, bottom, fs=8):
    """Name boxes and dashed lifelines, in inch coordinates."""
    for x, name in zip(xs, names):
        w = 0.075 * len(name) + 0.25
        ax.add_patch(FancyBboxPatch((x - w / 2, top - 0.3), w, 0.3, boxstyle="round,pad=0.02",
                                    fc=SOFT, ec=INK2, lw=0.8))
        ax.text(x, top - 0.15, name, ha="center", va="center", fontsize=fs, weight="bold", color=INK)
        ax.plot([x, x], [top - 0.3, bottom], color=INK2, lw=0.7, ls=(0, (4, 3)), zorder=0)


def _arrow(ax, x0, x1, y, label, color, dashed=False, fs=8, bold=True):
    ax.annotate("", xy=(x1, y), xytext=(x0, y),
                arrowprops=dict(arrowstyle="-|>", color=color, lw=1.2, shrinkA=0, shrinkB=0,
                                ls=(0, (4, 2)) if dashed else "-"))
    ax.text((x0 + x1) / 2, y + 0.04, label, ha="center", va="bottom", fontsize=fs,
            weight="bold" if bold else "normal", color=INK)


def _box(ax, xc, y, text, w, fs=8):
    ax.add_patch(FancyBboxPatch((xc - w / 2, y - 0.14), w, 0.28, boxstyle="round,pad=0.02",
                                fc="white", ec=INK2, lw=0.8))
    ax.text(xc, y, text, ha="center", va="center", fontsize=fs, color=INK)


def fig8():
    """The protocol only, drawn at IEEE column width (3.5 in) so the text prints at 8 pt.
    Times and sizes are in Tables III-V of the paper, not in the figure."""
    W, H = 3.5, 2.75
    fig, ax = plt.subplots(figsize=(W, H))
    ax.set_xlim(0, W); ax.set_ylim(-H, 0); ax.axis("off")
    xd, xg = 0.75, 2.6
    _lanes(ax, (xd, xg), ("Drone", "GCS"), -0.02, -2.6)
    _arrow(ax, xd, xg, -0.62, "public key (once)", INK2, dashed=True, bold=False)
    _arrow(ax, xg, xd, -0.98, "1  CHALLENGE (32 B)", BLUE)
    _box(ax, xd, -1.3, r"2  $\sigma$ = Sign($sk$, $M$)", 1.3)
    _arrow(ax, xd, xg, -1.72, r"3  AUTH = $M \parallel \sigma$", ORANGE)
    _box(ax, xg, -2.04, r"4  Verify($pk$, $M$, $\sigma$)", 1.4)
    _arrow(ax, xg, xd, -2.45, "5  RESULT", BLUE)
    # T_auth bracket on the GCS side: challenge sent -> signature verified
    xb = 3.38
    ax.plot([xb - 0.06, xb, xb, xb - 0.06], [-0.98, -0.98, -2.18, -2.18], color=INK2, lw=0.8)
    ax.text(xb + 0.05, -1.58, r"$T_{\mathrm{auth}}$", ha="left", va="center", fontsize=8, color=INK)
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / "fig8_seq_authentication.pdf")
    fig.savefig(OUT / "fig8_seq_authentication.png")
    plt.close(fig)


def fig9():
    """One real authentication each, as captured (real MAVLink 2 V2_EXTENSION packets, 64 B of data),
    drawn at IEEE column width (3.5 in). Median examples from run link_20261128_004020 (seq 249, 1829).
    Times (ms) are from the Wireshark recording, challenge = 0. Not to scale."""
    W, H = 3.5, 2.55
    fig, axes = plt.subplots(1, 2, figsize=(W, H))
    fig.subplots_adjust(left=0, right=1, bottom=0, top=1, wspace=0.04)
    cases = [("Ed25519", [("0", "CHALLENGE", "G"), ("18.0", "AUTH", "D"), ("18.3", "RESULT", "G")],
              "1 packet, 162 B"),
             ("ML-DSA-44", [("0", "CHALLENGE", "G"), ("62.4", "AUTH 1/11", "D"), ("", "2/11", "D"),
                            ("", None, "dots"), ("", "10/11", "D"), ("65.2", "AUTH 11/11", "D"),
                            ("65.4", "RESULT", "G")], "11 packets, 2,738 B")]
    w = W / 2
    for ax, (alg, events, footer) in zip(axes, cases):
        ax.set_xlim(0, w); ax.set_ylim(-H, 0); ax.axis("off")
        xd, xg = 0.66, 1.45
        ax.text((xd + xg) / 2, -0.02, alg, ha="center", va="top", fontsize=9, weight="bold", color=INK)
        _lanes(ax, (xd, xg), ("Drone", "GCS"), -0.27, -2.15, fs=7.5)
        ax.text(0.02, -0.6, "ms", ha="left", va="center", fontsize=7, color=INK2)
        y0, y1 = -0.83, -2.05
        step = (y0 - y1) / (len(cases[1][1]) - 1)
        # Ed25519 rows are spread over the same height as ML-DSA-44 rows
        stride = (len(cases[1][1]) - 1) / (len(events) - 1)
        for i, (t, label, who) in enumerate(events):
            y = y0 - i * stride * step
            if who == "dots":
                ax.text((xd + xg) / 2, y, "⋮", ha="center", va="center", fontsize=9, color=INK2)
                continue
            x0, x1, col = (xg, xd, BLUE) if who == "G" else (xd, xg, ORANGE)
            _arrow(ax, x0, x1, y, label, col, fs=7, bold=False)
            if t:
                ax.text(0.02, y, t, ha="left", va="center", fontsize=7, color=INK2)
        ax.text((xd + xg) / 2, -2.38, footer, ha="center", va="center", fontsize=8, weight="bold", color=INK)
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / "fig9_seq_packets.pdf")
    fig.savefig(OUT / "fig9_seq_packets.png")
    plt.close(fig)


def fig10():
    d = Diagram(7.0, 5.85, {"Drone (ESP32 + MPU6050)": 1.7, "Ground station": 5.3})
    D, G = "Drone (ESP32 + MPU6050)", "Ground station"
    d.phase(-1.0, -1.92, "A  Registration, on the ground (once)")
    d.arrow(D, G, -1.42, "Drone public key", None, dashed=True, color=INK2)
    d.arrow(G, D, -1.76, "Ground-station public key", None, dashed=True, color=INK2)
    d.phase(-2.02, -2.97, "B  Before take-off: the drone proves who it is (Figure 8, measured in Step 3)")
    d.arrow(G, D, -2.47, "CHALLENGE", None, color=BLUE)
    d.arrow(D, G, -2.81, "AUTH = data | signature  \u2192  accepted", None, color=ORANGE)
    d.phase(-3.07, -3.9, "C  In flight: commands are signed by the ground station")
    d.arrow(G, D, -3.55, "Signed command (take off, waypoint, land ...)",
            "the drone verifies before acting:  Ed25519 19.8 ms · ML-DSA-44 13.4 ms · RSA 1.8 ms (ESP32, Step 1)",
            color=BLUE)
    d.phase(-4.0, -5.22, "D  In flight: sensor data (MPU6050) is signed by the drone (Step 5)")
    d.arrow(D, G, -4.47, "Signed telemetry (accelerometer, gyroscope)",
            "every message, or every N samples, or authenticate once and then use a fast session key",
            color=ORANGE)
    d.note(D, -4.72, "Step 5 measures: the highest signed rate,\nand whether signing disturbs the sensor sampling",
           width=3.1, side="right", color="#fff7ea", edge=ORANGE)
    d.phase(-5.32, -5.75, "E  Repeat B every few minutes, or after a reconnection")
    d.save("fig10_seq_mission")


if __name__ == "__main__":
    fig8()
    fig9()
    fig10()
    print(f"Diagrams in {OUT}")
