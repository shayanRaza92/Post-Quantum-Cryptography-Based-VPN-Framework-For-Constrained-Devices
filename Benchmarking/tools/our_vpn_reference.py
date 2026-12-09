#!/usr/bin/env python3
"""Our VPN's reference numbers and the ESP32's limits, for the tests that compare an existing VPN with ours
(6 WireGuard, 7 strongSwan, 8 OpenVPN). One place, so every test uses the same figures.

Sources
  * measured on the ESP32 (test 4, 4_whole_vpn/results/classical/esp32_results_run*.csv, arduino-esp32 3.3.12):
      classical handshake bytes, handshake failures, heap total, heap peak, firmware size
  * protocol sizes of the post-quantum VPN (PQC_VPN/README.md: messages 850 / 3,220 / 2,452 / 40 B);
    the classical protocol sizes there (346 B) match what test 4 measured
  * firmware size of both builds compiled with arduino-esp32 3.3.12 in benchmark mode
    (our_vpn_firmware_size.csv, made by `python our_vpn_reference.py --measure-flash`)
  * ESP32 app partition: 1,310,720 B (default partition table, "Maximum is 1310720 bytes" in every build)
  * handshake packets on the PC (our_vpn_pc_wire.csv, same script): tcpdump of 100 handshakes per build on
    loopback with MTU 1500 and segmentation offloads off, so packets and IP bytes count like a real link
  * handshake time ON THE PC (our_vpn_pc_handshake.csv, made by run_our_vpn_pc_handshake.sh): the real
    gateway + a simulated ESP32 in Linux (WSL2 Ubuntu) on the same PC where strongSwan and OpenVPN were
    timed, 3 runs x 100 handshakes per build. Only these times may stand next to tests 7 and 8; the
    ESP32 times of test 4 come from a different computer (240 MHz Xtensa, Wi-Fi).

The post-quantum VPN has not yet been measured on the ESP32 over Wi-Fi (test 4 re-run pending), so its
heap and timing are not given here; its flash size and handshake bytes are.

  python our_vpn_reference.py                  # print the numbers
  python our_vpn_reference.py --measure-flash  # recompile both builds and update our_vpn_firmware_size.csv
"""
import argparse
import csv
import os
import re
import shutil
import statistics
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent
REPO = BENCH.parent
TEST4 = BENCH / "4_whole_vpn" / "results" / "classical"
FLASH_CSV = HERE / "our_vpn_firmware_size.csv"
PC_HS_CSV = HERE / "our_vpn_pc_handshake.csv"
PC_WIRE_CSV = HERE / "our_vpn_pc_wire.csv"
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571}
ESP32_APP_PARTITION = 1_310_720
PQC_MESSAGES = (850, 3220, 2452, 40)            # PQC_VPN/README.md
CLASSICAL_MESSAGES = (82, 128, 96, 40)          # Non_PQC_VPN, same README table (sum 346 = measured)
IDE_CLI = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Arduino IDE" / "resources" / "app" / \
    "lib" / "backend" / "resources" / "arduino-cli.exe"


def _runs():
    out = []
    for p in sorted(TEST4.glob("esp32_results_run*.csv")):
        with open(p, encoding="utf-8") as fh:
            out.append({(r["id"], r["metric"]): r for r in csv.DictReader(fh)})
    return out


def _mean(runs, pid, metric, col="mean"):
    v = [float(r[(pid, metric)][col]) for r in runs if (pid, metric) in r]
    return statistics.mean(v) if v else None


def flash_sizes():
    d = {}
    if FLASH_CSV.exists():
        with open(FLASH_CSV, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                d[r["build"]] = int(r["firmware_bytes"])
    return d


def pc_handshake():
    """{build: (mean of per-run medians in ms, 95 % CI half-width, runs)} from our_vpn_pc_handshake.csv."""
    d = {}
    if PC_HS_CSV.exists():
        per = {}
        with open(PC_HS_CSV, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                per.setdefault(r["build"], []).append(float(r["median_ms"]))
        for b, v in per.items():
            ci = T95.get(len(v) - 1, 1.96) * statistics.stdev(v) / len(v) ** 0.5 if len(v) > 1 else None
            d[b] = (statistics.mean(v), ci, len(v))
    return d


def pc_wire():
    """{build: row} from our_vpn_pc_wire.csv (per-handshake medians of a tcpdump capture on the PC, MTU 1500):
    packets, data_packets, ip_bytes, largest_packet, tcp_payload ..."""
    d = {}
    if PC_WIRE_CSV.exists():
        with open(PC_WIRE_CSV, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                d[r["build"]] = {k: (float(v) if k != "build" else v) for k, v in r.items()}
    return d


def reference():
    """dict of the numbers; values are None when not available."""
    runs = _runs()
    fl = flash_sizes()
    hs = pc_handshake()
    wire = pc_wire()
    w = lambda b, k: wire.get(b, {}).get(k)
    return {
        "runs": len(runs),
        "esp32_app_partition": ESP32_APP_PARTITION,
        "esp32_heap_total": _mean(runs, "B7", "heap_total"),
        "our_vpn_classical_heap_peak": _mean(runs, "B7", "heap_peak_used"),
        "our_vpn_classical_heap_free_running": _mean(runs, "B7", "heap_free_now"),
        "our_vpn_classical_firmware_measured": _mean(runs, "B7", "flash_firmware_size"),
        "our_vpn_classical_handshake_bytes": _mean(runs, "B2", "handshake_bytes_on_wire"),
        "our_vpn_classical_handshake_failures": _mean(runs, "B2", "handshake_failures"),
        "our_vpn_classical_handshake_messages": len(CLASSICAL_MESSAGES),
        "our_vpn_pqc_handshake_bytes": sum(PQC_MESSAGES),
        "our_vpn_pqc_handshake_messages": len(PQC_MESSAGES),
        "our_vpn_pqc_largest_message": max(PQC_MESSAGES),
        "our_vpn_classical_firmware_compiled": fl.get("classical"),
        "our_vpn_pqc_firmware_compiled": fl.get("pqc"),
        "our_vpn_classical_pc_handshake_ms": hs.get("classical", (None,))[0],
        "our_vpn_classical_pc_handshake_ci": hs.get("classical", (None, None))[1],
        "our_vpn_pqc_pc_handshake_ms": hs.get("pqc", (None,))[0],
        "our_vpn_pqc_pc_handshake_ci": hs.get("pqc", (None, None))[1],
        "our_vpn_pc_handshake_runs": hs.get("pqc", (None, None, 0))[2],
        "our_vpn_classical_pc_packets": w("classical", "packets"),
        "our_vpn_pqc_pc_packets": w("pqc", "packets"),
        "our_vpn_classical_pc_ip_bytes": w("classical", "ip_bytes"),
        "our_vpn_pqc_pc_ip_bytes": w("pqc", "ip_bytes"),
        "our_vpn_classical_pc_largest_packet": w("classical", "largest_packet"),
        "our_vpn_pqc_pc_largest_packet": w("pqc", "largest_packet"),
    }


def table_bytes(ref, build):
    """(bytes, packets-or-messages, label) for our VPN's handshake in a table next to an IP-packet capture:
    the PC capture (all IP packets) when it exists, else the TCP payload and the number of messages."""
    if ref.get(f"our_vpn_{build}_pc_ip_bytes"):
        return (ref[f"our_vpn_{build}_pc_ip_bytes"], ref[f"our_vpn_{build}_pc_packets"],
                "IP packets incl. TCP set-up, measured on the same PC")
    src = "measured on the ESP32" if build == "classical" else "protocol sizes"
    return (ref[f"our_vpn_{build}_handshake_bytes"], ref[f"our_vpn_{build}_handshake_messages"], f"TCP payload, {src}")


def measure_flash(cli):
    """Compile Non_PQC_VPN and PQC_VPN esp32_client (copies, BENCHMARK_MODE 1, like test 4) and record the
    firmware size the ESP32 reports (ESP.getSketchSize() = .bin size - 32 B SHA-256 digest)."""
    rows = []
    for build, folder in (("classical", "Non_PQC_VPN"), ("pqc", "PQC_VPN")):
        with tempfile.TemporaryDirectory() as tmp:
            sk = Path(tmp) / "esp32_client"
            shutil.copytree(REPO / folder / "esp32_client", sk)
            cfg = sk / "config.h"
            cfg.write_text(re.sub(r"^#define BENCHMARK_MODE 0", "#define BENCHMARK_MODE 1",
                                  cfg.read_text(encoding="utf-8"), flags=re.M), encoding="utf-8")
            libs = ["--libraries", str(BENCH / "arduino_libraries")]
            if (REPO / folder / "arduino_libraries").exists():
                libs += ["--libraries", str(REPO / folder / "arduino_libraries")]
            out = Path(tmp) / "out"
            r = subprocess.run([str(cli), "compile", "--fqbn", "esp32:esp32:esp32", *libs, "--output-dir", str(out),
                                str(sk)], capture_output=True, text=True, encoding="utf-8", errors="replace")
            if r.returncode:
                raise SystemExit(f"{folder} did not compile:\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
            core = re.search(r"esp32:esp32\s+(\S+)", r.stdout)
            binsize = (out / "esp32_client.ino.bin").stat().st_size
            rows.append({"build": build, "sketch": f"{folder}/esp32_client", "benchmark_mode": 1,
                         "arduino_esp32_core": core.group(1) if core else "?",
                         "bin_bytes": binsize, "firmware_bytes": binsize - 32})
            print(f"{build}: {binsize - 32:,} B ({100 * (binsize - 32) / ESP32_APP_PARTITION:.1f} % of the app partition)")
    with open(FLASH_CSV, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"-> {FLASH_CSV}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--measure-flash", action="store_true")
    ap.add_argument("--cli", type=Path, default=IDE_CLI, help="arduino-cli.exe (default: the Arduino IDE's own)")
    a = ap.parse_args()
    if a.measure_flash:
        measure_flash(a.cli)
    for k, v in reference().items():
        print(f"{k:42s} {v if v is None or isinstance(v, int) else f'{v:,.1f}'}")
