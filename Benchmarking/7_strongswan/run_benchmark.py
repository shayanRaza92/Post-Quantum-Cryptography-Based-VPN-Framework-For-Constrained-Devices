#!/usr/bin/env python3
"""strongSwan (IKEv2/IPsec) benchmark in Docker: test 7, option A.

Runs on the Windows host (needs Docker Desktop). Two containers from the same
image: gateway pqc-sswan-gw 172.30.0.10 and client pqc-sswan-cl 172.30.0.20.

For every key-exchange MODE and RUN it:
  1. restarts both containers (a fresh charon, so the memory numbers are clean),
  2. loads a swanctl.conf with that mode's IKE proposal,
  3. starts tcpdump in the client (IKE on UDP 500/4500, ESP, IP fragments),
  4. runs container_scripts/bench_loop.py: N x (initiate -> ping -> terminate),
  5. copies the pcap, the logs and /proc/<charon>/status of both sides to results/.

It also records the install footprint once (results/footprint.csv).

Usage:
  python run_benchmark.py                   # all modes, 3 runs x 100 handshakes
  python run_benchmark.py --modes classical --runs 1 --cycles 10   # quick check
  python run_benchmark.py --down            # remove the containers and network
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
IMAGE = "pqc-bench/strongswan:6"
NET = "pqc-sswan-net"
SUBNET = "172.30.0.0/24"
GW, CL = "pqc-sswan-gw", "pqc-sswan-cl"
GW_IP, CL_IP = "172.30.0.10", "172.30.0.20"

# IKE proposals. Same AEAD/PRF everywhere, so only the key exchange changes.
# keN_ = RFC 9370 additional key exchange (sent in IKE_INTERMEDIATE).
MODES = {
    "classical":      "aes256gcm16-prfsha256-x25519",
    "hybrid_mlkem512": "aes256gcm16-prfsha256-x25519-ke1_mlkem512",
    "hybrid_mlkem768": "aes256gcm16-prfsha256-x25519-ke1_mlkem768",
    "pq_mlkem768":    "aes256gcm16-prfsha256-mlkem768",
}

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


def conf(mode_prop, me, me_ip, peer_ip, initiator):
    remote_addrs = f"remote_addrs = {peer_ip}" if initiator else ""
    return f"""connections {{
  gw {{
    version = 2
    local_addrs = {me_ip}
    {remote_addrs}
    proposals = {mode_prop}
    fragmentation = yes
    mobike = no
    local {{
      auth = pubkey
      certs = {me}Cert.pem
      id = {me_ip}
    }}
    remote {{
      auth = pubkey
      id = {peer_ip}
    }}
    children {{
      net {{
        local_ts = {me_ip}/32
        remote_ts = {peer_ip}/32
        esp_proposals = aes256gcm16
        mode = tunnel
        start_action = none
      }}
    }}
  }}
}}
"""


def wait_vici(c, secs=20):
    end = time.time() + secs
    while time.time() < end:
        if dexec(c, "swanctl --stats >/dev/null 2>&1", check=False).returncode == 0:
            return
        time.sleep(0.5)
    raise RuntimeError(f"charon in {c} did not come up")


def up():
    if sh(["docker", "image", "inspect", IMAGE], check=False).returncode != 0:
        print("building image ...", flush=True)
        sh(["docker", "build", "-t", IMAGE, "-f", str(HERE / "docker" / "Dockerfile"), str(HERE)],
           timeout=900)
    if sh(["docker", "network", "inspect", NET], check=False).returncode != 0:
        sh(["docker", "network", "create", "--subnet", SUBNET, NET])
    for name, ip, host in ((GW, GW_IP, "gw"), (CL, CL_IP, "cl")):
        if sh(["docker", "inspect", name], check=False).returncode != 0:
            sh(["docker", "run", "-d", "--name", name, "--hostname", host, "--network", NET,
                "--ip", ip, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", IMAGE])
        else:
            sh(["docker", "start", name])       # e.g. after Docker Desktop restarted
    for c in (GW, CL):
        wait_vici(c)
    # PKI: made once in the gateway, then copied to the client through the host.
    if dexec(GW, "test -f /certs/caCert.pem", check=False).returncode != 0:
        dexec(GW, f"/bench/gen_certs.sh /certs {GW_IP} {CL_IP} >/dev/null")
    tmp = RESULTS / "_certs_tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    for f in ("caCert.pem", "gwCert.pem", "gwKey.pem", "clCert.pem", "clKey.pem"):
        sh(["docker", "cp", f"{GW}:/certs/{f}", str(tmp / f)])
    dexec(CL, "mkdir -p /certs")
    for f in ("caCert.pem", "gwCert.pem", "clCert.pem", "clKey.pem"):
        sh(["docker", "cp", str(tmp / f), f"{CL}:/certs/{f}"])
    for f in tmp.iterdir():
        f.unlink()
    tmp.rmdir()
    for c, me in ((GW, "gw"), (CL, "cl")):
        dexec(c, f"cp /certs/caCert.pem /etc/swanctl/x509ca/ && "
                 f"cp /certs/{me}Cert.pem /etc/swanctl/x509/ && "
                 f"cp /certs/{me}Key.pem /etc/swanctl/private/")


def down():
    for c in (GW, CL):
        sh(["docker", "rm", "-f", c], check=False)
    sh(["docker", "network", "rm", NET], check=False)
    print("removed containers and network")


def proc_status(c):
    out = dexec(c, "cat /proc/$(pidof charon)/status").stdout
    keep = ("VmPeak", "VmSize", "VmHWM", "VmRSS", "RssAnon", "RssFile", "VmData", "Threads")
    d = {}
    for line in out.splitlines():
        k, _, v = line.partition(":")
        if k in keep:
            d[k] = int(v.split()[0])
    return d


def footprint():
    """Bytes on disk of what charon needs (binary, libs, plugins, OpenSSL)."""
    script = r"""
set -e
f() { stat -c %s "$1"; }
echo "charon_binary,$(f /usr/lib/strongswan/charon)"
echo "libcharon,$(f $(readlink -f /usr/lib/ipsec/libcharon.so.0))"
echo "libstrongswan,$(f $(readlink -f /usr/lib/ipsec/libstrongswan.so.0))"
echo "plugins_all,$(du -cb /usr/lib/ipsec/plugins/*.so | tail -1 | cut -f1)"
echo "plugins_count,$(ls /usr/lib/ipsec/plugins/*.so | wc -l)"
min=0; for p in openssl nonce random x509 pubkey pem pkcs1 pkcs8 kernel-netlink socket-default vici; do
  s=$(stat -c %s /usr/lib/ipsec/plugins/libstrongswan-$p.so); min=$((min+s)); done
echo "plugins_minimal_set,$min"
echo "libcrypto,$(f $(readlink -f /usr/lib/libcrypto.so.3))"
echo "libssl,$(f $(readlink -f /usr/lib/libssl.so.3))"
echo "openssl_providers_dir,$(du -sb /usr/lib/ossl-modules 2>/dev/null | cut -f1 || echo 0)"
echo "musl_libc,$(f $(readlink -f /lib/ld-musl-x86_64.so.1))"
echo "swanctl_binary,$(f /usr/sbin/swanctl)"
echo "strongswan_pkg_installed,$(apk info -s strongswan 2>/dev/null | sed -n 2p | awk '{print $1*($2=="MiB"?1048576:($2=="KiB"?1024:1))}')"
"""
    out = dexec(CL, script, stdin="").stdout
    rows = [line.split(",", 1) for line in out.strip().splitlines() if "," in line]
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
    print(f"=== {tag} ===", flush=True)
    for c in (GW, CL):
        dexec(c, "rm -f /var/log/charon.log", check=False)
    sh(["docker", "restart", "-t", "2", GW, CL])
    for c in (GW, CL):
        wait_vici(c)
    # restart keeps the container filesystem (certs stay); write this mode's config
    dexec(GW, "cat > /etc/swanctl/conf.d/bench.conf",
          stdin=conf(MODES[mode], "gw", GW_IP, CL_IP, initiator=False))
    dexec(CL, "cat > /etc/swanctl/conf.d/bench.conf",
          stdin=conf(MODES[mode], "cl", CL_IP, GW_IP, initiator=True))
    for c in (GW, CL):
        r = dexec(c, "swanctl --load-all 2>&1")
        if "loaded connection 'gw'" not in r.stdout:
            raise RuntimeError(f"{c} config load failed:\n{r.stdout}")
    mem_idle = {"gw": proc_status(GW), "cl": proc_status(CL)}

    pcap_in = f"/tmp/{tag}.pcap"
    dexec(CL, f"rm -f {pcap_in}")
    sh(["docker", "exec", "-d", CL, "tcpdump", "-i", "eth0", "-U", "-s", "0", "-w", pcap_in,
        "udp port 500 or udp port 4500 or ip proto 50 or (ip[6:2] & 0x1fff != 0)"])
    time.sleep(1.5)

    t0 = time.time()
    r = dexec(CL, f"python3 -u /bench/bench_loop.py --mode {mode} --cycles {cycles} "
                  f"--interval {interval} --peer {GW_IP}", check=False,
              timeout=cycles * 30 + 120)
    elapsed = time.time() - t0
    (outdir / f"{tag}.log").write_text(r.stdout + r.stderr, encoding="utf-8")

    mem_after = {"gw": proc_status(GW), "cl": proc_status(CL)}
    time.sleep(1)
    dexec(CL, "pkill -INT tcpdump", check=False)
    time.sleep(1.5)
    sh(["docker", "cp", f"{CL}:{pcap_in}", str(outdir / f"{tag}.pcap")])
    for c, who in ((GW, "gw"), (CL, "cl")):
        sh(["docker", "cp", f"{c}:/var/log/charon.log", str(outdir / f"{tag}_charon_{who}.log")])

    # BENCH lines -> csv (same columns as the ESP32 csvs)
    with open(outdir / f"{tag}.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "metric", "n", "mean", "median", "p95", "std", "min", "max", "unit"])
        for line in r.stdout.splitlines():
            if line.startswith("BENCH,"):
                w.writerow(line.split(",")[1:])
    with open(outdir / f"{tag}_cycles.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cycle", "initiate_ms", "ok", "charon_rss_kb"])
        for line in r.stdout.splitlines():
            if line.startswith("CYCLE,"):
                w.writerow(line.split(",")[1:])
    with open(outdir / f"{tag}_memory.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        keys = sorted({k for d in list(mem_idle.values()) + list(mem_after.values()) for k in d})
        w.writerow(["side", "phase"] + [f"{k}_kB" if k != "Threads" else k for k in keys])
        for phase, m in (("idle_config_loaded", mem_idle), ("after_cycles", mem_after)):
            for side in ("gw", "cl"):
                w.writerow([side, phase] + [m[side].get(k, "") for k in keys])
    ok = "DONE" in r.stdout
    fails = [l for l in r.stdout.splitlines() if l.startswith("BENCH") and "handshake_failures" in l]
    print(f"  {'ok' if ok else 'INCOMPLETE'} in {elapsed:.0f}s  {fails[0] if fails else ''}", flush=True)
    if not ok:
        print(r.stdout[-1500:], r.stderr[-1500:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--cycles", type=int, default=100)
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--first-run", type=int, default=1, help="number of the first run (to resume)")
    ap.add_argument("--down", action="store_true")
    ap.add_argument("--set-mode", choices=list(MODES),
                    help="demo: start the containers, load this mode's config, and stop (no benchmark, "
                         "nothing in results/ is touched); then use swanctl by hand")
    a = ap.parse_args()
    if a.down:
        down()
        return
    if a.set_mode:
        up()
        for c in (GW, CL):
            dexec(c, ": > /var/log/charon.log", check=False)
            dexec(c, "swanctl --terminate --ike gw --timeout 3 >/dev/null 2>&1", check=False)
        dexec(GW, "cat > /etc/swanctl/conf.d/bench.conf",
              stdin=conf(MODES[a.set_mode], "gw", GW_IP, CL_IP, initiator=False))
        dexec(CL, "cat > /etc/swanctl/conf.d/bench.conf",
              stdin=conf(MODES[a.set_mode], "cl", CL_IP, GW_IP, initiator=True))
        for c in (GW, CL):
            print(dexec(c, "swanctl --load-all 2>&1").stdout.strip().splitlines()[-1])
        print(f"ready: mode {a.set_mode} ({MODES[a.set_mode]}) loaded on {GW} and {CL}")
        return
    up()
    footprint()
    for run in range(a.first_run, a.first_run + a.runs):
        for mode in a.modes.split(","):
            run_mode(mode, run, a.cycles, a.interval)
    print("all done")


if __name__ == "__main__":
    sys.exit(main())
