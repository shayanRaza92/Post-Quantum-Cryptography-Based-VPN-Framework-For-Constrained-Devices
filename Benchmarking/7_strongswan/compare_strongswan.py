#!/usr/bin/env python3
"""Aggregates the strongSwan Docker runs and sets them against the ESP32.

Reads   results/<mode>/<mode>_run<N>.csv            (bench_loop.py BENCH lines)
        results/<mode>/<mode>_run<N>_pcap.csv       (analyze_ike_pcap.py)
        results/<mode>/<mode>_run<N>_memory.csv     (/proc/<charon>/status)
        results/footprint.csv                       (bytes on disk)
        ../6_wireguard/results/kpi_summary.csv      (ESP32 limits + WireGuard)
Writes  results/kpi_summary.csv  and  results/comparison.md

Each KPI = mean over runs of the per-run value (median for times), +- 95 % CI
(Student t), like test 6.
"""
import csv
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
WG_KPI = HERE.parent / "6_wireguard" / "results" / "kpi_summary.csv"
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


def wg_kpis():
    d = {}
    if WG_KPI.exists():
        with open(WG_KPI, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                d[(r["kpi"].strip())] = float(r["mean"]) if r["mean"] else None
    return d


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
    wg = wg_kpis()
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
    wg_fw = wg.get("Firmware size, with WireGuard")
    wg_nofw = wg.get("Firmware size, same sketch without WireGuard")
    wg_cost = (wg_fw - wg_nofw) if wg_fw and wg_nofw else None
    L += ["", "## 2. Code size vs the ESP32 flash", "",
          f"ESP32 app partition (default): **{ESP32_APP_PARTITION:,} B**. "
          "strongSwan sizes are x86-64 Alpine binaries (Xtensa code would differ, "
          "but the order of magnitude is what matters here).", "",
          "| What | Bytes | % of ESP32 app partition |", "|---|---|---|"]
    for name, b in (("charon + libcharon + libstrongswan (no plugins)", core),
                    ("+ smallest plugin set that can run this test (11 plugins)", min_set),
                    ("+ OpenSSL libcrypto 3.5 (needed for ML-KEM)", with_ossl),
                    (f"Everything installed (all {fp['plugins_count']} plugins, libcrypto, libssl, musl, swanctl)", all_in)):
        L.append(f"| {name} | {b:,} | {100 * b / ESP32_APP_PARTITION:.0f} % |")
    if wg_cost:
        L.append(f"| WireGuard-ESP32 on the ESP32 (firmware with − without), for scale | {wg_cost:,.0f} | "
                 f"{100 * wg_cost / ESP32_APP_PARTITION:.1f} % |")

    # ---- memory vs ESP32 heap
    heap_total = wg.get("Heap in total")
    heap_free = wg.get("Heap free before WireGuard starts")
    wg_tun = wg.get("Heap used by one tunnel (median)")
    L += ["", "## 3. Memory vs the ESP32 heap", "",
          f"ESP32 (measured in test 6): heap total **{heap_total:,.0f} B**, free before the VPN starts "
          f"**{heap_free:,.0f} B**; one WireGuard tunnel used **{wg_tun:,.0f} B**." if heap_total else "",
          "", "| charon (initiator), after 100 handshakes | " + " | ".join(LABEL[m] for m in present) +
          " | × ESP32 free heap |", "|---|" + "---|" * len(present) + "---|"]
    for key in ("charon initiator, private memory (heap/stack, RssAnon), after 100 handshakes",
                "charon initiator, resident memory (RSS), after 100 handshakes",
                "charon initiator, peak resident memory (VmHWM), after 100 handshakes"):
        vals = table.get(("memory", key, "bytes"), {})
        worst = max((v[0] for v in vals.values() if v[0]), default=None)
        L.append(f"| {key.split(', ', 1)[1]} | " + " | ".join(fmt(vals[m][0], "bytes") if m in vals else "n/a"
                                                          for m in present) +
                 (f" | {worst / heap_free:.0f}× |" if worst and heap_free else " | |"))

    # ---- vs WireGuard on ESP32
    hs_bytes = table.get(("bytes", "Handshake bytes on the link (IP packets)", "B"), {})
    hs_time = table.get(("handshake", "IKE handshake on the wire (pcap), median", "ms"), {})
    wg_payload = wg.get("Handshake bytes, UDP payload (pcap)")
    L += ["", "## 4. Next to WireGuard (test 6)", "",
          "| | WireGuard on ESP32 | " + " | ".join(f"strongSwan {LABEL[m]}" for m in present) + " |",
          "|---|---|" + "---|" * len(present)]
    if wg_payload:
        wg_ip = wg_payload + 2 * 28
        L.append(f"| Handshake bytes on the link (IP) | {wg_ip:,.0f} | " +
                 " | ".join(fmt(hs_bytes[m][0], "B") if m in hs_bytes else "n/a" for m in present) + " |")
    L.append("| Handshake messages | 2 | " + " | ".join(
        fmt(table[("bytes", "Handshake messages", "count")][m][0], "count") for m in present) + " |")
    wg_wire = wg.get("Handshake on the wire (pcap), median")
    L.append(f"| Handshake on the wire, median (ms) | {wg_wire:.1f} (ESP32 over Wi-Fi) | " +
             " | ".join(fmt(hs_time[m][0], "ms") + " (container↔container)" if m in hs_time else "n/a"
                        for m in present) + " |")
    L.append("| Post-quantum key exchange | no | " +
             " | ".join("no" if m == "classical" else "yes (ML-KEM)" for m in present) + " |")
    L.append("| Post-quantum authentication | no | " + " | ".join("no (Ed25519; no ML-DSA in 6.1.0)" for _ in present) + " |")
    L += ["", "Note: strongSwan times are between two containers on one PC (no Wi-Fi, a fast x86 CPU), "
          "so they are **not** comparable with the ESP32 times; bytes and message counts are.", ""]

    (RES / "comparison.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"wrote {RES / 'comparison.md'} and {RES / 'kpi_summary.csv'}")


if __name__ == "__main__":
    main()
