#!/usr/bin/env python3
"""OpenVPN benchmark in Docker: test 8.

Runs on the Windows host (needs Docker Desktop). Two containers from the same
image: server pqc-ovpn-srv 172.31.0.10 (tunnel 10.9.0.1) and client
pqc-ovpn-cl 172.31.0.20 (gets 10.9.0.2 from the server).

For every MODE and RUN it:
  1. (re)starts the OpenVPN server with that mode's TLS group and certificates,
  2. starts tcpdump in the client (UDP 1194 + IP fragments),
  3. runs container_scripts/bench_loop.py: N x (connect -> ping -> disconnect),
  4. copies the pcap, the logs and /proc/<openvpn>/status of the server to results/.

It also records the install footprint once (results/footprint.csv).

Usage:
  python run_benchmark.py                       # all modes, 3 runs x 100 connections
  python run_benchmark.py --modes classical --runs 1 --cycles 5    # quick check
  python run_benchmark.py --set-mode full_pq    # demo: start the server for one mode, then connect by hand
  python run_benchmark.py --down                # remove the containers and network
"""
import argparse
import csv
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
IMAGE = "pqc-bench/openvpn:2.7"
NET = "pqc-ovpn-net"
SUBNET = "172.31.0.0/24"
SRV, CL = "pqc-ovpn-srv", "pqc-ovpn-cl"
SRV_IP, CL_IP = "172.31.0.10", "172.31.0.20"
TUN_SRV = "10.9.0.1"

# mode -> (TLS 1.3 key-exchange group, certificate/signature algorithm)
MODES = {
    "classical":       ("X25519",         "ed25519"),
    "hybrid_mlkem768": ("X25519MLKEM768", "ed25519"),
    "pq_mlkem768":     ("MLKEM768",       "ed25519"),
    "pq_mlkem512":     ("MLKEM512",       "ed25519"),
    "full_pq":         ("MLKEM512",       "mldsa44"),
}
CERT_ALGS = ("ed25519", "mldsa44")

ENV = dict(os.environ, MSYS_NO_PATHCONV="1")


def sh(args, check=True, timeout=120, **kw):
    r = subprocess.run(args, capture_output=True, text=True, env=ENV, timeout=timeout,
                       encoding="utf-8", errors="replace", **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(args)}\n{r.stdout}\n{r.stderr}")
    return r


def dexec(c, cmd, check=True, timeout=120, stdin=None):
    args = ["docker", "exec"] + (["-i"] if stdin is not None else []) + [c, "sh", "-c", cmd]
    return sh(args, check=check, timeout=timeout, input=stdin)


COMMON = """dev tun
proto udp
tls-version-min 1.3
tls-groups {group}
data-ciphers AES-256-GCM
ca /certs/{alg}/ca.crt
cert /certs/{alg}/{who}.crt
key /certs/{alg}/{who}.key
verb 3
"""


def server_conf(group, alg):
    return COMMON.format(group=group, alg=alg, who="server") + f"""port 1194
topology subnet
server 10.9.0.0 255.255.255.0
dh none
keepalive 10 60
"""


def client_conf(group, alg):
    return COMMON.format(group=group, alg=alg, who="client") + f"""client
remote {SRV_IP} 1194
nobind
remote-cert-tls server
explicit-exit-notify 1
"""


def up():
    if sh(["docker", "image", "inspect", IMAGE], check=False).returncode != 0:
        print("building image ...", flush=True)
        sh(["docker", "build", "-t", IMAGE, "-f", str(HERE / "docker" / "Dockerfile"), str(HERE)], timeout=900)
    if sh(["docker", "network", "inspect", NET], check=False).returncode != 0:
        sh(["docker", "network", "create", "--subnet", SUBNET, NET])
    for name, ip, host in ((SRV, SRV_IP, "srv"), (CL, CL_IP, "cl")):
        if sh(["docker", "inspect", name], check=False).returncode != 0:
            sh(["docker", "run", "-d", "--name", name, "--hostname", host, "--network", NET, "--ip", ip,
                "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--device", "/dev/net/tun", IMAGE])
        else:
            sh(["docker", "start", name])
    # PKI: made in the server, copied to the client through the host (client gets no server key)
    tmp = RESULTS / "_certs_tmp"
    for alg in CERT_ALGS:
        if dexec(SRV, f"test -f /certs/{alg}/ca.crt", check=False).returncode != 0:
            print(dexec(SRV, f"/bench/gen_certs.sh /certs/{alg} {alg}").stdout.strip())
        tmp.mkdir(parents=True, exist_ok=True)
        dexec(CL, f"mkdir -p /certs/{alg}")
        for f in ("ca.crt", "client.crt", "client.key"):
            sh(["docker", "cp", f"{SRV}:/certs/{alg}/{f}", str(tmp / f)])
            sh(["docker", "cp", str(tmp / f), f"{CL}:/certs/{alg}/{f}"])
            (tmp / f).unlink()
    if tmp.exists():
        tmp.rmdir()


def down():
    for c in (SRV, CL):
        sh(["docker", "rm", "-f", c], check=False)
    sh(["docker", "network", "rm", NET], check=False)
    print("removed containers and network")


def proc_status(c):
    out = dexec(c, "cat /proc/$(pidof openvpn | cut -d' ' -f1)/status", check=False).stdout
    keep = ("VmPeak", "VmSize", "VmHWM", "VmRSS", "RssAnon", "RssFile", "VmData", "Threads")
    d = {}
    for line in out.splitlines():
        k, _, v = line.partition(":")
        if k in keep:
            d[k] = int(v.split()[0])
    return d


def start_server(mode):
    group, alg = MODES[mode]
    for c in (SRV, CL):
        dexec(c, "pkill openvpn; pkill tcpdump; sleep 0.5; true", check=False)
    dexec(SRV, "cat > /etc/openvpn/server.conf", stdin=server_conf(group, alg))
    dexec(CL, "cat > /etc/openvpn/client.conf", stdin=client_conf(group, alg))
    dexec(SRV, ": > /var/log/openvpn-server.log")
    sh(["docker", "exec", "-d", SRV, "openvpn", "--config", "/etc/openvpn/server.conf",
        "--log", "/var/log/openvpn-server.log"])
    end = time.time() + 20
    while time.time() < end:
        if "Initialization Sequence Completed" in dexec(SRV, "cat /var/log/openvpn-server.log").stdout:
            return
        time.sleep(0.3)
    raise RuntimeError("OpenVPN server did not start:\n" + dexec(SRV, "cat /var/log/openvpn-server.log").stdout)


def footprint():
    """Bytes on disk of what openvpn needs (binary + every shared library it links)."""
    script = r"""
f() { stat -c %s "$(readlink -f "$1")"; }
echo "openvpn_binary,$(f /usr/sbin/openvpn)"
ldd /usr/sbin/openvpn | awk '/=>/ {print $1","$3}' | while IFS=, read name path; do
  echo "lib:$name,$(f $path)"; done
echo "musl_libc,$(f /lib/ld-musl-x86_64.so.1)"
echo "openvpn_pkg_installed,$(apk info -s openvpn 2>/dev/null | sed -n 2p | awk '{print $1*($2=="MiB"?1048576:($2=="KiB"?1024:1))}')"
"""
    out = dexec(CL, script, stdin="").stdout
    rows = [l.split(",", 1) for l in out.strip().splitlines() if "," in l]
    # musl's libc appears in ldd as the loader; avoid counting it twice
    rows = [r for r in rows if not r[0].startswith("lib:libc.musl")]
    RESULTS.mkdir(exist_ok=True)
    with open(RESULTS / "footprint.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["item", "bytes"])
        w.writerows(rows)
    print("footprint:", dict(rows))


def run_mode(mode, run, cycles, interval):
    outdir = RESULTS / mode
    outdir.mkdir(parents=True, exist_ok=True)
    tag = f"{mode}_run{run}"
    print(f"=== {tag} ({MODES[mode][0]} / {MODES[mode][1]}) ===", flush=True)
    start_server(mode)
    mem_idle = proc_status(SRV)

    pcap_in = f"/tmp/{tag}.pcap"
    dexec(CL, f"rm -f {pcap_in}")
    sh(["docker", "exec", "-d", CL, "tcpdump", "-i", "eth0", "-U", "-s", "0", "-w", pcap_in,
        "udp port 1194 or (ip[6:2] & 0x1fff != 0)"])
    time.sleep(1.5)

    t0 = time.time()
    try:
        r = dexec(CL, f"python3 -u /bench/bench_loop.py --mode {mode} --cycles {cycles} "
                      f"--interval {interval} --peer {SRV_IP} --tunnel-peer {TUN_SRV}",
                  check=False, timeout=cycles * 30 + 120)
    except subprocess.TimeoutExpired as e:          # keep what was printed; run is marked INCOMPLETE
        dexec(CL, "pkill -f bench_loop.py; pkill openvpn; true", check=False)
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        r = subprocess.CompletedProcess(e.cmd, 1, out, "TIMEOUT\n")
    elapsed = time.time() - t0
    (outdir / f"{tag}.log").write_text(r.stdout + r.stderr, encoding="utf-8")

    time.sleep(1)
    mem_after = proc_status(SRV)
    dexec(CL, "pkill -INT tcpdump", check=False)
    time.sleep(1.5)
    sh(["docker", "cp", f"{CL}:{pcap_in}", str(outdir / f"{tag}.pcap")])
    sh(["docker", "cp", f"{SRV}:/var/log/openvpn-server.log", str(outdir / f"{tag}_server.log")])

    with open(outdir / f"{tag}.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "metric", "n", "mean", "median", "p95", "std", "min", "max", "unit"])
        for line in r.stdout.splitlines():
            if line.startswith("BENCH,"):
                w.writerow(line.split(",")[1:])
    with open(outdir / f"{tag}_cycles.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cycle", "connect_ms", "ok", "client_rss_kb", "client_rssanon_kb"])
        for line in r.stdout.splitlines():
            if line.startswith("CYCLE,"):
                w.writerow(line.split(",")[1:])
    with open(outdir / f"{tag}_memory.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        keys = sorted(set(mem_idle) | set(mem_after))
        w.writerow(["side", "phase"] + [f"{k}_kB" if k != "Threads" else k for k in keys])
        w.writerow(["server", "idle_started"] + [mem_idle.get(k, "") for k in keys])
        w.writerow(["server", "after_cycles"] + [mem_after.get(k, "") for k in keys])
    ok = "DONE" in r.stdout
    fails = [l for l in r.stdout.splitlines() if l.startswith("BENCH") and "handshake_failures" in l]
    print(f"  {'ok' if ok else 'INCOMPLETE'} in {elapsed:.0f}s  {fails[0] if fails else ''}", flush=True)
    if not ok:
        print(r.stdout[-1500:], r.stderr[-1500:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--first-run", type=int, default=1, help="number of the first run (to resume)")
    ap.add_argument("--cycles", type=int, default=100)
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--down", action="store_true")
    ap.add_argument("--set-mode", choices=list(MODES),
                    help="demo: start the containers and this mode's server, then stop (results/ untouched)")
    a = ap.parse_args()
    if a.down:
        down()
        return
    up()
    if a.set_mode:
        start_server(a.set_mode)
        g, alg = MODES[a.set_mode]
        print(f"ready: OpenVPN server running in {SRV} with {g} / {alg}; client config written in {CL}")
        return
    footprint()
    for run in range(a.first_run, a.first_run + a.runs):
        for mode in a.modes.split(","):
            run_mode(mode, run, a.cycles, a.interval)
    print("all done")


if __name__ == "__main__":
    sys.exit(main())
