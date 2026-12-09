#!/usr/bin/env python3
"""Compile real OpenVPN 2.7.10 source files with the ESP32 compiler (test 8).

Same method as test 7's strongSwan attempt. Each file is compiled on its own with `-c`:
  pass 1  the source as it is
  pass 2  every missing system header replaced by an empty file (repeated until the
          compiler gets past them), to see the functions/constants/types that are
          missing behind the headers

Compiler: the core the Arduino IDE installs today, arduino-esp32 3.x (here 3.3.12,
ESP-IDF 5.5.5, GCC 14.2.0), with the flag files its Arduino build uses. Both crypto
back-ends are tried:
  mbedtls: OpenVPN's mbedTLS crypto backend (the ESP32 ships mbedTLS)
  openssl: OpenVPN's OpenSSL backend (the only one with ML-KEM / ML-DSA)
The mbedTLS files are compiled against the ESP32's *own* mbedTLS headers (they are
on ESP-IDF's include path), so that combination is the realistic "ESP32 port" case.

Usage (PowerShell, cmd or Git Bash):
  bash get_openvpn_source.sh                        # once: download + configure (Docker)
  python compile_openvpn_on_esp32.py ./openvpn-2.7.10
  python compile_openvpn_on_esp32.py ./openvpn-2.7.10 --backend mbedtls
Writes <backend>/ (summary.md, results.csv, logs/) and summary.md here.
"""
import argparse
import csv
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SS = HERE.parent.parent / "7_strongswan" / "esp32_compile_attempt"
sys.path.insert(0, str(SS))
from compile_on_esp32 import DEFAULT_PKG, classify, esp_flags_v3  # noqa: E402

# (file in src/openvpn, what it does)
COMMON = [
    ("buffer.c", "byte buffers (plain C)"),
    ("packet_id.c", "replay protection counters"),
    ("reliable.c", "reliable transport for the TLS control channel"),
    ("crypto.c", "data-channel encryption (backend-neutral part)"),
    ("ssl.c", "TLS control channel / key negotiation"),
    ("ssl_pkt.c", "control-packet format (HARD_RESET, ACK, ...)"),
    ("push.c", "PUSH_REQUEST / PUSH_REPLY (server sends settings)"),
    ("options.c", "config-file parser"),
    ("init.c", "start-up: open tun, sockets, keys"),
    ("openvpn.c", "main()"),
    ("forward.c", "main packet loop (tun <-> socket)"),
    ("event.c", "event loop (epoll / poll / select)"),
    ("socket.c", "UDP/TCP sockets"),
    ("tun.c", "virtual network device (/dev/net/tun)"),
    ("route.c", "adds routes for the tunnel"),
    ("networking_sitnl.c", "Linux netlink: addresses and routes"),
    ("manage.c", "management interface (TCP / Unix socket)"),
    ("platform.c", "user/group, chroot, daemon"),
    ("run_command.c", "runs up/down scripts (fork + exec)"),
    ("multi.c", "server mode: many clients"),
]
BACKEND = {
    "mbedtls": [("crypto_mbedtls.c", "mbedTLS crypto backend (data channel)"),
                ("ssl_mbedtls.c", "mbedTLS TLS backend (control channel)")],
    "openssl": [("crypto_openssl.c", "OpenSSL crypto backend (data channel)"),
                ("ssl_openssl.c", "OpenSSL TLS backend (ML-KEM groups, ML-DSA certs)")],
}


def gcc_version(gcc):
    out = subprocess.run([str(gcc), "--version"], capture_output=True, text=True).stdout
    return out.splitlines()[0] if out else str(gcc)


def run_combo(src, backend, core_version=None):
    pkg = DEFAULT_PKG
    gcc, flags, core, idf = esp_flags_v3(pkg, core_version)
    label = backend
    out = HERE / label
    logs = out / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    shim = out / "_shim_headers"
    if shim.exists():
        shutil.rmtree(shim)
    shim.mkdir()
    cfgdir = out / "_cfg"
    cfgdir.mkdir(exist_ok=True)
    cfg = src / f"config_{backend}.h"
    if not cfg.exists():
        raise SystemExit(f"{cfg} missing: run get_openvpn_source.sh (both configures must succeed)")
    shutil.copyfile(cfg, cfgdir / "config.h")
    incs = [f"-I{cfgdir.as_posix()}"] + [f"-I{(src / p).as_posix()}" for p in
                                          ("src/openvpn", "src/compat", "include", ".")]

    def compile_one(f, use_shim):
        extra = [f"-I{shim.as_posix()}"] if use_shim else []
        cmd = [str(gcc)] + flags + incs + extra + ["-DHAVE_CONFIG_H", "-Os", "-fmax-errors=400",
                                                   "-c", f.as_posix(), "-o", "NUL" if gcc.suffix else "/dev/null"]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        return r.returncode, r.stdout + r.stderr

    rows, stubbed = [], []
    files = COMMON + BACKEND[backend]
    for name, purpose in files:
        f = src / "src" / "openvpn" / name
        rc1, log1 = compile_one(f, False)
        for _ in range(80):
            rc2, log2 = compile_one(f, True)
            m = re.search(r"fatal error: ([^:]+): No such file or directory", log2)
            if not m:
                break
            hdr = m.group(1).strip()
            (shim / hdr).parent.mkdir(parents=True, exist_ok=True)
            (shim / hdr).write_text("/* empty stub: header not in ESP-IDF */\n", encoding="utf-8")
            stubbed.append(hdr)
        kind, what = classify(log1) if rc1 else ("", "")
        impl = sorted(set(re.findall(r"implicit declaration of function '([^']+)'", log2)))
        undecl = sorted(set(re.findall(r"'([A-Za-z_][A-Za-z0-9_]*)' undeclared", log2)))
        rows.append({"file": name, "purpose": purpose,
                     "pass1": "compiled" if rc1 == 0 else "FAILED", "pass1_first_problem": kind,
                     "pass1_detail": what, "pass2": "compiled" if rc2 == 0 else "FAILED",
                     "pass2_errors": len(re.findall(r"\berror:", log2)),
                     "missing_functions": " ".join(impl), "undeclared": " ".join(undecl)})
        for tag, log in (("pass1", log1), ("pass2", log2)):
            t = log
            for p, rep in ((src.as_posix(), "<openvpn>"), (str(src), "<openvpn>"), (pkg.resolve().as_posix(), "<esp32-package>"),
                           (str(pkg.resolve()), "<esp32-package>"), (out.as_posix(), "<this-folder>"), (str(out), "<this-folder>")):
                t = t.replace(p, rep)
            (logs / f"{name}.{tag}.log").write_text(t, encoding="utf-8")
        print(f"  {'ok  ' if rc1 == 0 else 'FAIL'} {name:22s} pass1: {kind} {what}   pass2: "
              f"{'compiled' if rc2 == 0 else 'FAILED'} ({rows[-1]['pass2_errors']} errors)")

    # OpenVPN's own functions (defined at the start of a line in src/openvpn/*.c and *.h, OpenVPN's style;
    # the .h files hold its static inline functions) can look "missing" when a declaration is hidden:
    # FreeRTOS's list.h uses the same include guard (LIST_H) as OpenVPN's list.h, so OpenVPN's hash_*
    # declarations and inline functions are skipped.
    own_src = "\n".join(f.read_text(encoding="utf-8", errors="replace")
                        for pat in ("*.c", "*.h") for f in (src / "src" / "openvpn").glob(pat))
    is_own = lambda name: re.search(rf"^{re.escape(name)}\(", own_src, re.M) is not None
    for r in rows:
        fn = r["missing_functions"].split()
        r["missing_functions"] = " ".join(x for x in fn if not is_own(x))
        r["hidden_openvpn_functions"] = " ".join(x for x in fn if is_own(x))
    with open(out / "results.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    ok1 = sum(r["pass1"] == "compiled" for r in rows)
    ok2 = sum(r["pass2"] == "compiled" for r in rows)
    uniq = sorted(set(stubbed))
    allfun = sorted({x for r in rows for x in r["missing_functions"].split()})
    hidden = sorted({x for r in rows for x in r["hidden_openvpn_functions"].split()})
    allund = sorted({x for r in rows for x in r["undeclared"].split()})
    L = [f"# OpenVPN 2.7.10 vs the ESP32 compiler: {backend} backend", "",
         f"Compiler: `{gcc_version(gcc)}` (arduino-esp32 core {core}, ESP-IDF {idf}). OpenVPN configured with "
         f"`--with-crypto-library={backend}`. Each file compiled on its own with `-c`. "
         "Generated by `compile_openvpn_on_esp32.py`.", "",
         f"**Pass 1 (as-is): {ok1} of {len(rows)} compiled. Pass 2 (missing headers stubbed, "
         f"{len(uniq)} headers): {ok2} of {len(rows)} compiled.**", "",
         f"Headers ESP-IDF {idf} lacks: " + ", ".join(f"`{h}`" for h in uniq), "",
         "| File | What it does | Pass 1 | First problem | Pass 2 (errors) | Functions not in ESP-IDF (first 6) |",
         "|---|---|---|---|---|---|"]
    for r in rows:
        prob = f"{r['pass1_first_problem']}: `{r['pass1_detail']}`" if r["pass1_first_problem"] else ""
        fn = r["missing_functions"].split()
        L.append(f"| `{r['file']}` | {r['purpose']} | {r['pass1']} | {prob} | {r['pass2']} ({r['pass2_errors']}) | "
                 + ", ".join(f"`{x}`" for x in fn[:6]) + (" …" if len(fn) > 6 else "") + " |")
    L += ["", f"All functions missing ({len(allfun)}): " + ", ".join(f"`{x}`" for x in allfun), "",
          f"OpenVPN's own functions hidden by a name clash ({len(hidden)}): " + ", ".join(f"`{x}`" for x in hidden)
          + (" (FreeRTOS's `list.h` and OpenVPN's `list.h` share the include guard `LIST_H`; FreeRTOS's comes first)"
             if hidden else ""), "",
          f"All undeclared constants/identifiers ({len(allund)}): " + ", ".join(f"`{x}`" for x in allund)]
    (out / "summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"  -> {label}: pass 1 {ok1}/{len(rows)}, pass 2 {ok2}/{len(rows)} ({len(uniq)} headers stubbed)")
    return {"combo": label, "compiler": gcc_version(gcc), "core": core, "idf": idf, "backend": backend,
            "files": len(rows), "pass1_compiled": ok1, "pass2_compiled": ok2, "headers_missing": len(uniq),
            "functions_missing": len(allfun), "hidden_by_name_clash": len(hidden), "undeclared": len(allund), "missing_headers": " ".join(uniq)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src", type=Path, help="openvpn-2.7.10 tree from get_openvpn_source.sh")
    ap.add_argument("--core-version", help="arduino-esp32 3.x version (default: newest installed)")
    ap.add_argument("--backend", choices=["mbedtls", "openssl", "both"], default="both")
    a = ap.parse_args()
    src = a.src.resolve()
    bes = ["mbedtls", "openssl"] if a.backend == "both" else [a.backend]
    res = []
    for be in bes:
        print(f"\n=== {be} ===")
        res.append(run_combo(src, be, a.core_version))
    with open(HERE / "results_overview.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(res[0]))
        w.writeheader()
        w.writerows(res)
    L = ["# OpenVPN 2.7.10 source vs the ESP32 compiler (overview)", "",
         "| Compiler | Crypto backend | Files | Pass 1: compiled | Pass 2: compiled | Headers missing | "
         "Functions missing | Hidden by name clash | Undeclared identifiers |", "|---|---|---|---|---|---|---|---|---|"]
    for r in res:
        L.append(f"| [{r['compiler'].split(' (')[0]} / ESP-IDF {r['idf']}]({r['combo']}/summary.md) | {r['backend']} | "
                 f"{r['files']} | {r['pass1_compiled']} | {r['pass2_compiled']} | {r['headers_missing']} | "
                 f"{r['functions_missing']} | {r['hidden_by_name_clash']} | {r['undeclared']} |")
    (HERE / "summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\noverview -> summary.md, results_overview.csv")


if __name__ == "__main__":
    main()
