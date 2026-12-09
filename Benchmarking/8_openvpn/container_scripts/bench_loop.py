#!/usr/bin/env python3
"""Runs inside the OpenVPN *client* container.

For one mode it does N cycles of
    start `openvpn --config /etc/openvpn/client.conf`  ->  wait for
    "Initialization Sequence Completed" (TLS handshake + PUSH_REPLY + tun up)
    ->  ping through the tunnel (mid-run only)  ->  SIGTERM (explicit-exit-notify)
and prints lines in the same format as the other tests:

    BENCH,id,metric,n,mean,median,p95,std,min,max,unit
    CYCLE,i,connect_ms,ok,client_rss_kb,client_rssanon_kb

connect_ms is wall-clock from process start to the "Initialization Sequence
Completed" log line, so it includes OpenVPN's own start-up (reading config,
loading keys/certs) and tun set-up, like swanctl's time included VICI in test 7.
The pcap analysed on the host gives the pure on-wire handshake time.
"""
import argparse
import os
import select
import signal
import statistics
import subprocess
import time

DONE = "Initialization Sequence Completed"


def proc_status(pid):
    d = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("VmRSS", "VmHWM", "RssAnon"):
                    d[k] = int(v.split()[0])
    except OSError:
        pass
    return d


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
    try:
        out = subprocess.run(["ping", "-c", str(count), "-i", "0.01", "-W", "1", "-w", "30", "-s", "56", dst],
                             capture_output=True, text=True, timeout=40).stdout
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
    return [float(l.split("time=")[1].split()[0]) for l in out.splitlines() if "time=" in l]


def connect(conf, timeout):
    """Start the client; return (process, ms until DONE or None, log text)."""
    # Reads the raw pipe with os.read (no Python-side buffering). select() + readline()
    # missed the last line when it was already in Python's buffer (4 false "failures"
    # in the first full run, each with tun0 already up).
    t0 = time.perf_counter()
    p = subprocess.Popen(["openvpn", "--config", conf], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, bufsize=0)
    fd, buf, end = p.stdout.fileno(), b"", t0 + timeout
    while time.perf_counter() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf += chunk
            if DONE.encode() in buf:
                return p, (time.perf_counter() - t0) * 1000.0, buf.decode(errors="replace")
        elif p.poll() is not None:
            break
    return p, None, buf.decode(errors="replace")


def stop(p):
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)       # client sends explicit-exit-notify, then exits
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    # drain remaining output for at most 2 s (never a blocking read), then close the pipe
    fd, end = p.stdout.fileno(), time.perf_counter() + 2
    try:
        while time.perf_counter() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r and not os.read(fd, 65536):
                break
        p.stdout.close()
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True)
    ap.add_argument("--cycles", type=int, default=100)
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--conf", default="/etc/openvpn/client.conf")
    ap.add_argument("--peer", default="172.31.0.10", help="server's LAN address (plain ping)")
    ap.add_argument("--tunnel-peer", default="10.9.0.1", help="server's tunnel address")
    ap.add_argument("--pings", type=int, default=200)
    ap.add_argument("--timeout", type=float, default=20.0)
    a = ap.parse_args()

    plain = ping_rtts(a.peer, a.pings)
    conn_ms, rss, anon, fails, tun_rtts = [], [], [], 0, []
    for i in range(1, a.cycles + 1):
        p, ms, log = connect(a.conf, a.timeout)
        ok = ms is not None
        st = proc_status(p.pid) if ok else {}
        print(f"CYCLE,{i},{ms if ok else 0:.3f},{int(ok)},{st.get('VmRSS', '')},{st.get('RssAnon', '')}",
              flush=True)
        if ok:
            conn_ms.append(ms)
            rss.append(st.get("VmRSS", 0))
            anon.append(st.get("RssAnon", 0))
            if i == a.cycles // 2:
                tun_rtts = ping_rtts(a.tunnel_peer, a.pings)
        else:
            fails += 1
            print("FAIL_OUTPUT," + log.replace("\n", " | ")[-600:], flush=True)
        stop(p)
        time.sleep(a.interval)

    bid = f"O_{a.mode}"
    stats_line(bid, "openvpn_connect_time", conn_ms, "ms")
    stats_line(bid, "client_rss_tunnel_up", rss, "kB")
    stats_line(bid, "client_rssanon_tunnel_up", anon, "kB")
    stats_line(bid, "ping_rtt_plain", plain, "ms")
    stats_line(bid, "ping_rtt_tunnel", tun_rtts, "ms")
    print(f"BENCH,{bid},handshake_failures,{a.cycles},{fails},,,,,,count")
    print("DONE")


if __name__ == "__main__":
    main()
