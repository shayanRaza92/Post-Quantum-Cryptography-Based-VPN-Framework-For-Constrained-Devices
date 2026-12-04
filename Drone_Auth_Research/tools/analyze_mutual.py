#!/usr/bin/env python3
"""Summary of a mutual-authentication run (tools/gcs_link_test.py --mutual).

    python3 tools/analyze_link.py   results/e3/raw/link_<date>_<time>     # first: packets of the drone's AUTH
    python3 tools/analyze_mutual.py results/e3/raw/link_<date>_<time>

Writes results/e3/link_<date>_<time>/mutual_summary.csv, one line per algorithm, style and data size:
  n, lost (either direction), verified both ways, the one-way time T_auth and the mutual time
  T_mutual (challenge sent -> drone's verdict received, median with 95% bootstrap CI), the reverse part
  alone, drone verification and GCS signing time, the GCS message (packets, bytes), and for real
  MAVLink styles the air time of both signed messages on a 57,600-baud radio (10 bits per byte).
"""
import csv
import json
import math
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
BAUD_BYTES_PER_S = 57600 / 10


def median_ci(v, reps=10000, seed=1):
    v = np.asarray(v, float)
    if len(v) == 0:
        return float("nan"), float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    meds = np.median(rng.choice(v, size=(reps, len(v)), replace=True), axis=1)
    return float(np.median(v)), float(np.percentile(meds, 2.5)), float(np.percentile(meds, 97.5))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    run = Path(sys.argv[1])
    meta = json.loads((run / "meta.json").read_text())
    if not meta.get("mutual"):
        sys.exit("This run was not made with --mutual.")
    log = list(csv.DictReader(open(run / "gcs_log.csv")))
    per_path = ROOT / "results" / "e3" / run.name / "per_message.csv"
    fwd_bytes = {}
    if per_path.exists():
        for r in csv.DictReader(open(per_path)):
            fwd_bytes[int(r["seq"])] = float(r["mavlink_bytes"]) if r["mavlink_bytes"] not in ("", "nan") else math.nan
    groups = {}
    for r in log:
        groups.setdefault((r["algorithm"], r["style"], int(r["data_len"])), []).append(r)
    num = lambda rows, k: [float(x[k]) for x in rows if x.get(k) not in (None, "")]
    out_rows = []
    for (alg, style, dlen), rows in groups.items():
        both = [x for x in rows if x["lost"] == "0" and x.get("mutual_lost") == "0"]
        ok = [x for x in both if x.get("auth_ok") == "1" and x.get("challenge_ok") == "1" and x.get("mutual_ok") == "1"]
        t1 = median_ci(num(both, "rtt_ms"))
        tm = median_ci(num(both, "mutual_total_ms"))
        fb = [fwd_bytes.get(int(x["seq"]), math.nan) for x in both]
        fb = [b for b in fb if b == b]
        gb = num(both, "gcsauth_bytes")
        real_mav = style in ("tunnel", "v2ext")
        air = (np.median(fb) + np.median(gb)) / BAUD_BYTES_PER_S * 1000 if real_mav and fb and gb else math.nan
        out_rows.append({
            "algorithm": alg, "style": style, "data_len": dlen, "n": len(rows), "lost": len(rows) - len(both),
            "verified_both_ways": len(ok),
            "t_auth_one_way_median_ms": round(t1[0], 2), "t_auth_ci_low": round(t1[1], 2), "t_auth_ci_high": round(t1[2], 2),
            "t_mutual_median_ms": round(tm[0], 2), "t_mutual_ci_low": round(tm[1], 2), "t_mutual_ci_high": round(tm[2], 2),
            "t_mutual_p95_ms": round(float(np.percentile(num(both, "mutual_total_ms"), 95)), 2) if both else math.nan,
            "reverse_median_ms": round(float(np.median(num(both, "reverse_ms"))), 2) if both else math.nan,
            "drone_verify_median_ms": round(float(np.median(num(both, "drone_verify_ms"))), 3) if both else math.nan,
            "gcs_sign_median_ms": round(float(np.median(num(both, "gcs_sign_ms"))), 3) if both else math.nan,
            "gcsauth_packets": int(np.median(num(both, "gcsauth_frames"))) if both else "",
            "gcsauth_bytes_median": float(np.median(gb)) if gb else math.nan,
            "drone_auth_mavlink_bytes_median": float(np.median(fb)) if fb else math.nan,
            "air_time_both_directions_ms": round(air, 1) if air == air else math.nan,
        })
    out = ROOT / "results" / "e3" / run.name
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "mutual_summary.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
        w.writeheader()
        w.writerows(out_rows)
    print(f"negative tests (corrupted GCS signature): {meta.get('mutual_negative_tests')}")
    for r in out_rows:
        print(f"{r['algorithm']:11s} {r['style']:6s} {r['data_len']:5d} B  n={r['n']} lost={r['lost']} "
              f"ok={r['verified_both_ways']}  one-way {r['t_auth_one_way_median_ms']} ms  "
              f"mutual {r['t_mutual_median_ms']} [{r['t_mutual_ci_low']}, {r['t_mutual_ci_high']}] ms  "
              f"drone verify {r['drone_verify_median_ms']} ms  GCS pkts {r['gcsauth_packets']}  "
              f"air both ways {r['air_time_both_directions_ms']} ms")
    print(f"-> {out / 'mutual_summary.csv'}")


if __name__ == "__main__":
    main()
