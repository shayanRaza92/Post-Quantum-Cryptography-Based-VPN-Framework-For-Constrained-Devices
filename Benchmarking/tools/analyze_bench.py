#!/usr/bin/env python3
"""
Works out all results of a CryptoBench run (the sketches in 1_authentication, 2_key_exchange and 3_mldsa_levels) from the saved log.

    ../.venv/bin/python tools/analyze_bench.py 2_key_exchange/results/kex_x25519_vs_mlkem512_run1.log   (from FYP/Benchmarking)

Every statistic is computed here from the single runs (RAW lines), not taken from the ESP32's summary:
  median with a 95% confidence interval (bootstrap, 10,000 resamples, fixed seed), mean, standard
  deviation, CV (= sd / mean), min, p95, p99 (nearest rank, as on the ESP32) and max.
For key exchange it also adds, run by run:
  esp32_handshake = keygen + finish   (what the ESP32 does in one VPN handshake)
  total           = keygen + respond + finish

Writes next to the log, in a folder named after it:
  samples.csv, summary.csv, memory.csv, sizes.csv, checks.csv, meta.txt, results.md and graphs/*.png
It stops with an error if a known-answer test failed, a run failed, or the log is incomplete.
"""
import argparse
import csv
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker

CPU_MHZ = 240
COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600"]       # fixed order: algorithm 1, 2, 3, 4
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"
BOOT = 10_000


def parse(log_path):
    d = {"meta": {}, "kat": {}, "raw": defaultdict(dict), "sum": {}, "size": {}, "stack": {}, "heap": {},
         "check": {}, "leak": {}, "errors": [], "algs": [], "begin": False, "end": False, "kind": {}}
    for line in Path(log_path).read_text(errors="replace").splitlines():
        line = line.strip()
        if line == "### BEGIN BENCH":
            d["begin"] = True
        elif line == "### END BENCH":
            d["end"] = True
        if not d["begin"]:
            continue
        p = line.split(",")
        tag = p[0]
        if tag == "META":
            d["meta"][p[1]] = ",".join(p[2:])
        elif tag == "PROGRESS" and "start (" in line:
            d["algs"].append(p[1])
            d["kind"][p[1]] = line.split("start (")[1].split(";")[0]
        elif tag == "KAT":
            d["kat"][p[1]] = p[2]
        elif tag == "RAW":
            alg, op, start = p[1], p[2], int(p[3])
            vals = [int(v) for v in ",".join(p[4:]).split()]
            for k, v in enumerate(vals):
                d["raw"][(alg, op)][start + k] = v
        elif tag == "SUM":
            d["sum"][(p[1], p[2])] = dict(x.split("=") for x in p[3:])
        elif tag == "SIZE":
            d["size"][p[1]] = {k: int(v) for k, v in (x.split("=") for x in p[2:])}
        elif tag == "STACK":
            d["stack"][(p[1], p[2])] = int(p[3])
        elif tag == "HEAP":
            d["heap"][(p[1], p[2])] = (int(p[3]), len(p) > 4)
        elif tag == "CHECK":
            d["check"][p[1]] = (int(p[3].split("_")[0]), int(p[4].split("_")[0]))
        elif tag == "LEAK":
            d["leak"][p[1]] = {k: int(v) for k, v in (x.split("=") for x in p[2:])}
        elif tag == "ERROR":
            d["errors"].append(line)
    return d


def stats(ms, rng):
    ms = np.asarray(ms, dtype=float)
    n = len(ms)
    s = np.sort(ms)
    rank = lambda q: s[max(int(np.ceil(q * n)) - 1, 0)]
    boot = np.median(rng.choice(ms, size=(BOOT, n), replace=True), axis=1) if n > 1 else np.array([s[0]])
    mean, sd = float(ms.mean()), float(ms.std(ddof=1)) if n > 1 else 0.0
    return {"n": n, "median": float(np.median(ms)), "ci_low": float(np.percentile(boot, 2.5)),
            "ci_high": float(np.percentile(boot, 97.5)), "mean": mean, "sd": sd,
            "cv_pct": 100 * sd / mean if mean else 0.0, "min": float(s[0]), "p95": float(rank(0.95)),
            "p99": float(rank(0.99)), "max": float(s[-1])}


def fmt(v):
    return f"{v:,.0f}" if v >= 1000 else f"{v:,.2f}" if v >= 1 else f"{v:.3f}"


def style(ax):
    ax.set_facecolor("white")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(TEXT2)
    ax.tick_params(colors=TEXT2, labelcolor=TEXT)
    ax.grid(axis="y", color=GRID, linewidth=0.8, which="major")
    ax.set_axisbelow(True)


def bar_figure(path, title, groups, algs, value, whisker, ylabel, log=True):
    """Grouped bars: one group per operation, one bar per algorithm; median and a p99 whisker."""
    fig, ax = plt.subplots(figsize=(max(6.5, 1.9 * len(groups) * max(1, len(algs) / 2)), 4.2), dpi=200)
    style(ax)
    width = 0.8 / len(algs)
    x = np.arange(len(groups))
    for i, alg in enumerate(algs):
        vals = [value(alg, g) for g in groups]
        tops = [whisker(alg, g) for g in groups]
        pos = x - 0.4 + width * (i + 0.5)
        ok = [v is not None for v in vals]
        px = [p for p, o in zip(pos, ok) if o]
        pv = [v for v, o in zip(vals, ok) if o]
        pt = [t for t, o in zip(tops, ok) if o]
        ax.bar(px, pv, width * 0.92, color=COLORS[i % len(COLORS)], label=alg, edgecolor="white", linewidth=1)
        ax.errorbar(px, pv, yerr=[np.zeros(len(pv)), np.array(pt) - np.array(pv)], fmt="none",
                    ecolor=TEXT2, elinewidth=1, capsize=3)
        for xx, v, t in zip(px, pv, pt):
            ax.annotate(fmt(v), (xx, t), textcoords="offset points", xytext=(0, 3), ha="center",
                        fontsize=7, color=TEXT)
    ax.set_xticks(x, groups)
    if log:                                       # bars start at a round power of ten, plain numbers
        ax.set_yscale("log")
        lows = [value(a, g) for a in algs for g in groups if value(a, g)]
        ax.set_ylim(bottom=10 ** np.floor(np.log10(min(lows))))
        ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_ylabel(ylabel, color=TEXT)
    ax.set_title(title, color=TEXT, fontsize=11, loc="left")
    ax.legend(frameon=False, fontsize=8, ncols=min(4, len(algs)), loc="upper left", bbox_to_anchor=(0, -0.1))
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def cdf_figure(path, title, series, xlabel):
    fig, ax = plt.subplots(figsize=(6.5, 4), dpi=200)
    style(ax)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    for i, (name, ms) in enumerate(series):
        s = np.sort(ms)
        ax.step(s, np.arange(1, len(s) + 1) / len(s), where="post", color=COLORS[i % len(COLORS)],
                linewidth=2, label=name)
    ax.set_xscale("log")
    ax.set_ylim(0, 1.02)
    ax.set_xlabel(xlabel, color=TEXT)
    ax.set_ylabel("share of runs finished", color=TEXT)
    ax.set_title(title, color=TEXT, fontsize=11, loc="left")
    ax.legend(frameon=False, fontsize=8, loc="lower right")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log")
    ap.add_argument("--out", help="output folder (default: <log folder>/<log name>)")
    args = ap.parse_args()
    log = Path(args.log)
    out = Path(args.out) if args.out else log.parent / log.stem
    (out / "graphs").mkdir(parents=True, exist_ok=True)
    d = parse(log)

    problems = list(d["errors"])
    if not d["end"]:
        problems.append("the log has no '### END BENCH' line: the run did not finish")
    problems += [f"known-answer test FAILED: {a}" for a, r in d["kat"].items() if r != "PASS"]
    problems += [f"{a}: {w} of {n} runs gave different keys/answers" for a, (n, w) in d["check"].items() if w]
    for (a, op), s in d["sum"].items():
        if int(s["fail"]):
            problems.append(f"{a} {op}: {s['fail']} runs returned an error")
    for (a, op), (_, err) in d["heap"].items():
        if err:
            problems.append(f"{a} {op}: the memory run returned an error")

    rng = np.random.default_rng(20261204)
    algs = [a for a in d["algs"] if d["kat"].get(a) == "PASS"]
    ops = {a: [] for a in algs}
    ms = {}
    for (a, op), runs in d["raw"].items():
        idx = sorted(runs)
        if idx != list(range(len(idx))):
            problems.append(f"{a} {op}: missing RAW samples")
        ms[(a, op)] = np.array([runs[i] for i in idx], dtype=float) / CPU_MHZ / 1000.0   # cycles -> ms
        ops[a].append(op)
    kex = [a for a in algs if d["kind"].get(a) == "kex"]
    for a in kex:                                     # same run index = same handshake
        if all((a, o) in ms for o in ("keygen", "respond", "finish")):
            ms[(a, "esp32_handshake")] = ms[(a, "keygen")] + ms[(a, "finish")]
            ms[(a, "total")] = ms[(a, "keygen")] + ms[(a, "respond")] + ms[(a, "finish")]
            ops[a] += ["esp32_handshake", "total"]

    # ---- samples.csv and summary.csv --------------------------------------------------------
    with open(out / "samples.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "operation", "run", "ms"])
        for (a, op), v in ms.items():
            for i, x in enumerate(v):
                w.writerow([a, op, i, f"{x:.6f}"])
    S = {}
    cols = ["n", "median", "ci_low", "ci_high", "mean", "sd", "cv_pct", "min", "p95", "p99", "max"]
    with open(out / "summary.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "operation"] + [c + ("" if c in ("n", "cv_pct") else "_ms") for c in cols])
        for a in algs:
            for op in ops[a]:
                S[(a, op)] = st = stats(ms[(a, op)], rng)
                w.writerow([a, op] + [st["n"]] + [f"{st[c]:.4f}" for c in cols[1:]])
                dev = d["sum"].get((a, op))           # the ESP32's own median must agree
                if dev and abs(float(dev["median_us"]) / 1000 - st["median"]) > 0.001 * st["median"] + 0.001:
                    problems.append(f"{a} {op}: median differs from the ESP32's own value")

    with open(out / "memory.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "operation", "stack_bytes", "peak_heap_bytes"])
        for (a, op), v in d["stack"].items():
            w.writerow([a, op, v, d["heap"].get((a, op), ("", 0))[0]])
    with open(out / "sizes.csv", "w", newline="") as f:
        w = csv.writer(f)
        for a, s in d["size"].items():
            w.writerow([a] + [f"{k}={v}" for k, v in s.items()])
    with open(out / "checks.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "known_answer_test", "runs_checked", "runs_wrong", "free_heap_before", "free_heap_after"])
        for a in d["algs"]:
            n, wr = d["check"].get(a, ("", ""))
            lk = d["leak"].get(a, {})
            w.writerow([a, d["kat"].get(a, "missing"), n, wr, lk.get("free_before", ""), lk.get("free_after", "")])
    (out / "meta.txt").write_text("\n".join(f"{k}: {v}" for k, v in d["meta"].items()) + "\n")

    # ---- results.md -------------------------------------------------------------------------
    md = [f"# Results of `{log.name}`\n", f"Sketch: {d['meta'].get('sketch', '?')}  ",
          f"Board: {d['meta'].get('chip', '?')}, {d['meta'].get('cpu_mhz', '?')} MHz; Arduino core "
          f"{d['meta'].get('arduino_core', '?')}, ESP-IDF {d['meta'].get('esp_idf', '?')}  ",
          f"Runs: {d['meta'].get('runs', '?')}; total time {d['meta'].get('total_seconds', '?')} s\n"]
    md.append("## Checks\n")
    md.append("| Algorithm | Known-answer test | Runs where both sides agreed |\n|---|---|---|")
    for a in d["algs"]:
        n, wr = d["check"].get(a, (None, None))
        md.append(f"| {a} | {d['kat'].get(a, 'missing')} | {'' if n is None else f'{n - wr} of {n}'} |")
    md.append("\n## Time (ms)\n")
    md.append("| Algorithm | Operation | Median | 95% CI of median | Mean | CV | p95 | p99 | Max | n |")
    md.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for a in algs:
        for op in ops[a]:
            s = S[(a, op)]
            md.append(f"| {a} | {op} | {fmt(s['median'])} | {fmt(s['ci_low'])}-{fmt(s['ci_high'])} | {fmt(s['mean'])} "
                      f"| {s['cv_pct']:.1f}% | {fmt(s['p95'])} | {fmt(s['p99'])} | {fmt(s['max'])} | {s['n']} |")
    md.append("\n## Memory (bytes)\n")
    md.append(f"Stack meter check: {d['stack'].get(('_calibration', '16384_byte_array'), '?')} B for a 16,384-byte "
              f"array; heap meter check: {d['heap'].get(('_calibration', '4096_byte_malloc'), ('?',))[0]} B for a "
              "4,096-byte malloc.\n")
    md.append("| Algorithm | Operation | Stack | Peak heap |\n|---|---|---:|---:|")
    for (a, op), v in d["stack"].items():
        if not a.startswith("_"):
            md.append(f"| {a} | {op} | {v:,} | {d['heap'].get((a, op), (0,))[0]:,} |")
    md.append("\n## Sizes (bytes)\n")
    for a, s in d["size"].items():
        md.append(f"* **{a}**: " + ", ".join(f"{k.replace('_', ' ')} {v:,}" for k, v in s.items()))
    if problems:
        md.append("\n## PROBLEMS\n")
        md += [f"* {p}" for p in problems]
    (out / "results.md").write_text("\n".join(md) + "\n")

    # ---- graphs -----------------------------------------------------------------------------
    sig = [a for a in algs if d["kind"].get(a) == "sig"]
    get = lambda key: (lambda a, g: S[(a, g)][key] if (a, g) in S else None)
    if sig:
        bar_figure(out / "graphs" / "fig_sig_time.png", "Signature time on the ESP32 (bar = median, line = p99)",
                   ["keygen", "sign", "verify"], sig, get("median"), get("p99"), "time (ms, log scale)")
        cdf_figure(out / "graphs" / "fig_sign_spread.png", "How signing time is spread over 1,000 messages",
                   [(a, ms[(a, "sign")]) for a in sig if (a, "sign") in ms], "signing time (ms, log scale)")
    if kex:
        bar_figure(out / "graphs" / "fig_kex_time.png", "Key-exchange steps on the ESP32 (bar = median, line = p99)",
                   ["keygen", "respond", "finish"], kex, get("median"), get("p99"), "time (ms, log scale)")
        hs = [a for a in kex if (a, "esp32_handshake") in S]
        fig, ax = plt.subplots(figsize=(6.5, 0.6 * len(hs) + 1.4), dpi=200)
        style(ax)
        ax.grid(axis="y", visible=False)
        ax.grid(axis="x", color=GRID, linewidth=0.8)
        y = np.arange(len(hs))[::-1]
        med = [S[(a, "esp32_handshake")]["median"] for a in hs]
        p99 = [S[(a, "esp32_handshake")]["p99"] for a in hs]
        ax.barh(y, med, 0.6, color=[COLORS[kex.index(a) % len(COLORS)] for a in hs], edgecolor="white")
        ax.errorbar(med, y, xerr=[np.zeros(len(hs)), np.array(p99) - np.array(med)], fmt="none", ecolor=TEXT2,
                    elinewidth=1, capsize=3)
        for yy, m, q in zip(y, med, p99):
            ax.annotate(f"{fmt(m)} ms (p99 {fmt(q)})", (q, yy), textcoords="offset points", xytext=(5, 0),
                        va="center", fontsize=8, color=TEXT)
        ax.set_yticks(y, hs)
        ax.set_xlim(0, max(p99) * 1.35)
        ax.set_xlabel("time (ms)", color=TEXT)
        ax.set_title("ESP32 work per handshake: keygen + finish (bar = median, line = p99)", color=TEXT,
                     fontsize=10, loc="left")
        fig.tight_layout()
        fig.savefig(out / "graphs" / "fig_kex_esp32_handshake.png")
        plt.close(fig)
        cdf_figure(out / "graphs" / "fig_kex_spread.png", "How the ESP32 handshake time is spread over 1,000 runs",
                   [(a, ms[(a, "esp32_handshake")]) for a in kex if (a, "esp32_handshake") in ms],
                   "keygen + finish (ms, log scale)")
        sz = {a: d["size"][a] for a in kex if a in d["size"]}
        if sz:
            fig, ax = plt.subplots(figsize=(6.5, 3.8), dpi=200)
            style(ax)
            names = list(sz)
            x = np.arange(len(names))
            for i, (key, label) in enumerate([("initiator_sends", "ESP32 sends (public key)"),
                                              ("responder_sends", "gateway sends (public key / ciphertext)")]):
                v = [sz[a][key] for a in names]
                ax.bar(x - 0.2 + 0.4 * i, v, 0.37, color=COLORS[i], label=label, edgecolor="white")
                for xx, vv in zip(x - 0.2 + 0.4 * i, v):
                    ax.annotate(f"{vv:,}", (xx, vv), textcoords="offset points", xytext=(0, 3), ha="center",
                                fontsize=7, color=TEXT)
            ax.set_xticks(x, names)
            ax.set_ylabel("bytes", color=TEXT)
            ax.set_title("Bytes each side sends in one key exchange", color=TEXT, fontsize=11, loc="left")
            ax.legend(frameon=False, fontsize=8, loc="upper left")
            fig.tight_layout()
            fig.savefig(out / "graphs" / "fig_kex_bytes.png")
            plt.close(fig)

    print((out / "results.md").read_text())
    if problems:
        print("PROBLEMS FOUND:\n  " + "\n  ".join(problems))
        sys.exit(1)
    print(f"All checks passed. Files in {out}")


if __name__ == "__main__":
    main()
