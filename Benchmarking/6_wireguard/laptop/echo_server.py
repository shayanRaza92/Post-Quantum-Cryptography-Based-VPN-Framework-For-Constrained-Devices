#!/usr/bin/env python3
"""
Laptop side of the WireGuard benchmark: the one program the ESP32 talks to, with and without the VPN.

It listens on 0.0.0.0, so the ESP32 reaches the SAME program two ways:
  * at the laptop's Wi-Fi IP  -> plain packets, no VPN
  * at 10.8.0.1               -> through the WireGuard tunnel (the kernel decrypts them first)

Ports (same as esp32_wg_bench/config.h):
  9201 TCP echo   sends back every byte                      (T3 round-trip time)
  9202 UDP echo   sends back every packet                    (T3 round-trip time, T2 "tunnel up" probe)
  9203 TCP sink   reads a 4-byte length + that many bytes, replies "OK"   (T4 TCP upload speed)
  9204 UDP sink   counts 'D' packets per tag; an 'E' packet asks for the count   (T4 UDP rate and loss)

Run (from 6_wireguard):
    python3 laptop/echo_server.py                       # keep it running during the ESP32 run
    python3 laptop/echo_server.py --log results/wg/server_blasts.csv
    python3 laptop/echo_server.py --check 127.0.0.1     # quick self-test from another terminal
    python3 laptop/echo_server.py --check 10.8.0.1      # same, through the laptop's own wg address
Standard library only.
"""
import argparse
import csv
import datetime as dt
import socket
import socketserver
import struct
import sys
import threading
import time

TCP_ECHO, UDP_ECHO, TCP_SINK, UDP_SINK = 9201, 9202, 9203, 9204


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while True:
            data = self.request.recv(4096)
            if not data:
                return
            self.request.sendall(data)


class TcpSink(socketserver.BaseRequestHandler):
    def handle(self):
        hdr = self._read(4)
        if hdr is None:
            return
        want = struct.unpack(">I", hdr)[0]
        got, t0 = 0, time.perf_counter()
        while got < want:
            chunk = self.request.recv(min(65536, want - got))
            if not chunk:
                return
            got += len(chunk)
        self.request.sendall(b"OK")
        ms = (time.perf_counter() - t0) * 1000
        print(f"  TCP sink: {got} B from {self.client_address[0]} in {ms:.0f} ms ({got * 8 / ms:.0f} kbps, laptop clock)")

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.request.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        # The ESP32 closing a connection abruptly (reset) is normal at the end of a test: no traceback
        if isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", UDP_ECHO))
    while True:
        data, addr = s.recvfrom(2048)
        s.sendto(data, addr)


def udp_sink(log_path):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind(("0.0.0.0", UDP_SINK))
    seen = {}   # tag -> set of sequence numbers (duplicates are counted once)
    size = {}
    answered = {}   # tag -> final count, so a repeated END (reply lost on the way back) gets the same answer
    while True:
        try:
            data, addr = s.recvfrom(4096)
        except ConnectionResetError:   # Windows reports an earlier ICMP "port unreachable" here: ignore
            continue
        if len(data) >= 9 and data[:1] == b"D":
            tag, seq = struct.unpack_from("<II", data, 1)
            if tag not in answered:
                seen.setdefault(tag, set()).add(seq)
                size[tag] = len(data)
        elif len(data) >= 5 and data[:1] == b"E":
            tag = struct.unpack_from("<I", data, 1)[0]
            repeat = tag in answered
            if not repeat:
                answered[tag] = len(seen.pop(tag, ()))
            count = answered[tag]
            s.sendto(b"C" + struct.pack("<II", tag, count), addr)
            if repeat:
                print(f"  UDP sink: repeated question from {addr[0]} (tag {tag:08x}), answered {count} again")
                continue
            print(f"  UDP sink: {count} packets from {addr[0]} (tag {tag:08x})")
            if log_path:
                with open(log_path, "a", newline="") as f:
                    csv.writer(f).writerow([dt.datetime.now().isoformat(timespec="seconds"), addr[0], f"{tag:08x}",
                                            count, size.pop(tag, 0)])
            if len(seen) > 100:   # forget blasts whose END never came
                seen.clear()
                size.clear()
            if len(answered) > 1000:
                answered.clear()


def check(host):
    """One round of every service, to test the server (and the firewall) without the ESP32."""
    ok = True
    with socket.create_connection((host, TCP_ECHO), timeout=3) as c:
        c.sendall(b"x" * 1023)
        got = b""
        while len(got) < 1023:
            got += c.recv(4096)
        ok &= got == b"x" * 1023
        print(f"TCP echo  {'OK' if got == b'x' * 1023 else 'FAIL'}")
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2)
    u.sendto(b"hello", (host, UDP_ECHO))
    r = u.recvfrom(2048)[0] == b"hello"
    ok &= r
    print(f"UDP echo  {'OK' if r else 'FAIL'}")
    with socket.create_connection((host, TCP_SINK), timeout=3) as c:
        c.sendall(struct.pack(">I", 100000) + b"\0" * 100000)
        r = c.recv(2) == b"OK"
        ok &= r
        print(f"TCP sink  {'OK' if r else 'FAIL'}")
    tag = 0x1234ABCD
    for seq in range(50):
        u.sendto(b"D" + struct.pack("<II", tag, seq) + b"\0" * 991, (host, UDP_SINK))
    time.sleep(0.2)
    u.sendto(b"E" + struct.pack("<I", tag), (host, UDP_SINK))
    rep = u.recvfrom(64)[0]
    count = struct.unpack_from("<I", rep, 5)[0]
    ok &= count == 50
    print(f"UDP sink  {'OK' if count == 50 else 'FAIL'} ({count}/50 counted)")
    print("All OK" if ok else "SOMETHING FAILED")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", help="CSV file to append each UDP blast the laptop received (optional)")
    ap.add_argument("--check", metavar="HOST", help="self-test a running server at HOST, then exit")
    a = ap.parse_args()
    if a.check:
        sys.exit(check(a.check))
    if a.log:
        with open(a.log, "a", newline="") as f:
            if f.tell() == 0:
                csv.writer(f).writerow(["time", "from", "tag", "packets_received", "packet_bytes"])
    for port, handler in ((TCP_ECHO, TcpEcho), (TCP_SINK, TcpSink)):
        srv = Server(("0.0.0.0", port), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=udp_echo, daemon=True).start()
    threading.Thread(target=udp_sink, args=(a.log,), daemon=True).start()
    print(f"Listening on all addresses: TCP echo {TCP_ECHO}, UDP echo {UDP_ECHO}, TCP sink {TCP_SINK}, UDP sink {UDP_SINK}")
    print("Reachable directly (laptop Wi-Fi IP) and through WireGuard (10.8.0.1). Ctrl+C to stop.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
