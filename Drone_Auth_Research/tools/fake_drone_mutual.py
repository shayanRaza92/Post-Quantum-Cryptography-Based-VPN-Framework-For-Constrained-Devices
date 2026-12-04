#!/usr/bin/env python3
"""A pretend drone on the laptop, to test tools/gcs_link_test.py --mutual without the ESP32.

It speaks the same protocol as firmware/sig_bench_unified/e3_link.ino (HELLO, GETKEY/PUBKEY,
CHALLENGE/AUTH/STAT/RESULT and the mutual messages GCSKEY, DCHALLENGE, GCSAUTH, DRESULT) for the
styles udp and v2ext, using the same signature code as the ground station. Timings are NOT
meaningful; this only checks that the messages, fragmentation and signatures fit together.

    tools/.venv/bin/python tools/fake_drone_mutual.py &
    tools/.venv/bin/python tools/gcs_link_test.py --no-capture --runs 3 --styles udp,v2ext --sizes 64 --mutual
"""
import os
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gcs_link_test as g                      # noqa: E402  (same constants, Signer, Verifier)

PORT_GCS = g.PORT
lib = g.build_mldsa_lib()
from pymavlink.dialects.v20 import common    # noqa: E402

mav_out = common.MAVLink(None, srcSystem=1, srcComponent=191)
mav_in = common.MAVLink(None, srcSystem=1, srcComponent=191)
mav_in.robust_parsing = True

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
gcs = ("127.0.0.1", PORT_GCS)
key = gcs_pk = alg = None
pend = None
frames, count, ftype, fseq = {}, None, None, None


def send_auth(msg, style):
    if style == 0:
        s.sendto(msg, gcs)
        return
    chunk = g.STYLE_CHUNK["v2ext"]
    n = (len(msg) + chunk - 1) // chunk
    for i in range(n):
        part = msg[i * chunk:(i + 1) * chunk]
        frag = msg[6:8] + bytes([i, n, len(part)]) + part
        s.sendto(mav_out.v2_extension_encode(0, 255, 190, 32769, list(frag.ljust(249, b"\0"))).pack(mav_out), gcs)


def on_gcsauth(msg):
    global pend
    h = g.parse_header(msg)
    data = msg[g.HDR:g.HDR + h["dlen"]]
    sig = msg[g.HDR + h["dlen"]:g.HDR + h["dlen"] + h["slen"]]
    signed = msg[:10] + b"\0\0" + data
    ok = pend and h["seq"] == pend[0] and data[:32] == pend[1] and g.Verifier(g.ALGS[alg], gcs_pk, lib).verify(signed, sig)
    s.sendto(g.header(g.DRESULT, alg, 0, h["seq"], 16, 0) + bytes([1 if ok else 0, 0, 0, 0]) + bytes(12), gcs)
    pend = None


hello_until = time.time() + 60
s.settimeout(0.5)
while True:
    if alg is None and time.time() < hello_until:
        s.sendto(g.header(g.HELLO, len(g.ALGS), 0, 0, 16, 0) + b"FAKE-DRONE".ljust(16, b"\0"), gcs)
    try:
        pkt, _ = s.recvfrom(65535)
    except socket.timeout:
        continue
    if pkt[:1] == b"\xfd":                                   # MAVLink GCSAUTH
        for m in mav_in.parse_buffer(pkt) or []:
            if m.get_type() != "V2_EXTENSION":
                continue
            pl = bytes(m.payload)
            sq, i, n, ln = int.from_bytes(pl[0:2], "big"), pl[2], pl[3], pl[4]
            if (g.GCSAUTH, sq) != (ftype, fseq):
                frames, ftype, fseq = {}, g.GCSAUTH, sq
            frames[i] = pl[5:5 + ln]
            if len(frames) == n:
                on_gcsauth(b"".join(frames[k] for k in range(n)))
        continue
    if pkt[:2] == b"DF":                                     # GCSKEY or GCSAUTH as DF frames
        t, sq, i, n = pkt[2], int.from_bytes(pkt[4:6], "big"), pkt[6], pkt[7]
        if (t, sq) != (ftype, fseq):
            frames, ftype, fseq = {}, t, sq
        frames[i] = pkt[10:10 + int.from_bytes(pkt[8:10], "big")]
        if len(frames) == n:
            whole = b"".join(frames[k] for k in range(n))
            if t == g.GCSKEY:
                gcs_pk = whole[g.HDR:]
                s.sendto(g.header(g.GCSKEY_OK, alg, 0, sq, 1, 0) + b"\x01", gcs)
            else:
                on_gcsauth(whole)
        continue
    h = g.parse_header(pkt)
    if not h:
        continue
    if h["type"] == g.GETKEY:
        alg = h["alg"]
        key = g.Signer(g.ALGS[alg], lib)
        s.sendto(g.header(g.PUBKEY, alg, 0, h["seq"], 0, len(key.pk)) + key.pk, gcs)
    elif h["type"] == g.CHALLENGE:
        style, mutual = h["style"] & 0x7F, h["style"] & 0x80
        data = pkt[g.HDR:g.HDR + 32] + b"FAKE-DRONE".ljust(16, b"\0") + bytes(8) + bytes(h["dlen"] - 56)
        signed = g.header(g.AUTH, alg, style, h["seq"], h["dlen"], 0) + data
        sig = key.sign(signed)
        send_auth(g.header(g.AUTH, alg, style, h["seq"], h["dlen"], len(sig)) + data + sig, style)
        s.sendto(g.header(g.STAT, alg, style, h["seq"], 16, 0) + bytes(16), gcs)
        if mutual:
            c = os.urandom(32)
            pend = (h["seq"], c)
            s.sendto(g.header(g.DCHALLENGE, alg, style, h["seq"], 32, 0) + c, gcs)
    elif h["type"] == g.DONE:
        break
print("fake drone: done")
