#!/usr/bin/env python3
"""Runs inside the strongSwan *client* container.

For one key-exchange mode it does N cycles of
    swanctl --initiate (IKE_SA + CHILD_SA up)  ->  ping through ESP  ->  swanctl --terminate
and prints lines in the same format the ESP32 sketches use:

    BENCH,id,metric,n,mean,median,p95,std,min,max,unit
    CYCLE,i,initiate_ms,ok,charon_rss_kb
    MEM,label,VmRSS_kB,VmHWM_kB

Timing is wall-clock around the blocking `swanctl --initiate` call, so it
includes the VICI round trip to charon (a few ms). The pcap analysed on the
host gives the pure on-wire handshake time.
"""
import argparse
import statistics
import subprocess
import time


def charon_status():
    pid = subprocess.run(["pidof", "charon"], capture_output=True, text=True).stdout.split()
    if not pid:
        return None, None
    rss = hwm = None
    with open(f"/proc/{pid[0]}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                hwm = int(line.split()[1])
    return rss, hwm


def stats_line(bid, metric, values, unit):
    if not values:
        print(f"BENCH,{bid},{metric},0,,,,,,,{unit}")
        return
    v = sorted(values)
    n = len(v)
    p95 = v[min(n - 1, int(round(0.95 * (n - 1))))]
    std = statistics.stdev(v) if n > 1 else 0.0
    print(f"BENCH,{bid},{metric},{n},{statistics.mean(v):.3f},{statistics.median(v):.3f},"
          f"{p95:.3f},{std:.3f},{v[0]:.3f},{v[-1]:.3f},{unit}")


def ping_rtts(dst, count):
    out = subprocess.run(["ping", "-c", str(count), "-i", "0.01", "-W", "1", "-s", "56", dst],
                         capture_output=True, text=True).stdout
    rtts = []
    for line in out.splitlines():
        if "time=" in line:
            rtts.append(float(line.split("time=")[1].split()[0]))
    return rtts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True)
    ap.add_argument("--cycles", type=int, default=100)
    ap.add_argument("--interval", type=float, default=0.5, help="pause between cycles (s)")
    ap.add_argument("--peer", default="172.30.0.10")
    ap.add_argument("--pings", type=int, default=200)
    a = ap.parse_args()

    rss0, _ = charon_status()
    print(f"MEM,idle_before,{rss0},")

    # --- RTT without the tunnel (no SA installed) ----------------------------
    plain = ping_rtts(a.peer, a.pings)

    init_ms, rss_up, fails = [], [], 0
    esp_rtts = []
    for i in range(1, a.cycles + 1):
        t0 = time.perf_counter()
        r = subprocess.run(["swanctl", "--initiate", "--child", "net", "--timeout", "10"],
                           capture_output=True, text=True)
        dt = (time.perf_counter() - t0) * 1000.0
        ok = r.returncode == 0 and "completed successfully" in r.stdout
        rss, _ = charon_status()
        print(f"CYCLE,{i},{dt:.3f},{int(ok)},{rss}", flush=True)
        if ok:
            init_ms.append(dt)
            rss_up.append(rss)
            if i == a.cycles // 2:       # one ping series through ESP mid-run
                esp_rtts = ping_rtts(a.peer, a.pings)
        else:
            fails += 1
            print("FAIL_OUTPUT," + r.stdout.replace("\n", " | ")[-400:], flush=True)
        subprocess.run(["swanctl", "--terminate", "--ike", "gw", "--timeout", "5"],
                       capture_output=True, text=True)
        time.sleep(a.interval)

    rss1, hwm1 = charon_status()
    print(f"MEM,after_cycles,{rss1},{hwm1}")

    bid = f"S_{a.mode}"
    stats_line(bid, "ike_initiate_time", init_ms, "ms")
    stats_line(bid, "charon_rss_tunnel_up", rss_up, "kB")
    stats_line(bid, "ping_rtt_plain", plain, "ms")
    stats_line(bid, "ping_rtt_esp", esp_rtts, "ms")
    print(f"BENCH,{bid},handshake_failures,{a.cycles},{fails},,,,,,count")
    print("DONE")


if __name__ == "__main__":
    main()
