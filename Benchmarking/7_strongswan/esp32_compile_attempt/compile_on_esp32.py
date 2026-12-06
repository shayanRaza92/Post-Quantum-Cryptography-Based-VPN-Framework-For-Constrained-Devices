#!/usr/bin/env python3
"""Compile real strongSwan 6.1.0 source files with the ESP32 compiler.

Same compiler, flags and ESP-IDF 4.4.7 headers that built the WireGuard firmware in
test 6 (arduino-esp32 core 2.0.17, xtensa-esp32-elf-gcc 8.4.0). Each file is
compiled on its own (-c), so we see which parts of strongSwan the ESP32 SDK can
take and which it cannot, and why.

The strongSwan tree was configured on Linux (Alpine) first so that config.h
exists, because that is the only platform strongSwan's build system supports for
charon. We then try the ESP32 compiler on that tree.

Usage:
  python compile_on_esp32.py <strongswan-6.1.0 source dir> [--core <arduino esp32 package dir>]
Writes logs/<file>.log, results.csv and summary.md next to this script.
"""
import argparse
import csv
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_PKG = Path.home() / ".arduino-wg" / "data" / "packages" / "esp32"

# (source file, layer, what it is for)
FILES = [
    # portable building blocks (expected to be fine: plain C)
    ("src/libstrongswan/collections/linked_list.c", "libstrongswan", "list container (plain C)"),
    ("src/libstrongswan/utils/chunk.c", "libstrongswan", "byte buffers (plain C + file mapping)"),
    ("src/libstrongswan/crypto/proposal/proposal_keywords.c", "libstrongswan", "parses 'aes256gcm16-...-mlkem768'"),
    ("src/libstrongswan/networking/host.c", "libstrongswan", "IP address object"),
    # the OS layer strongSwan sits on
    ("src/libstrongswan/library.c", "libstrongswan", "library start-up"),
    ("src/libstrongswan/threading/thread.c", "libstrongswan", "threads (pthread cancel, TLS)"),
    ("src/libstrongswan/threading/mutex.c", "libstrongswan", "locks / condition variables"),
    ("src/libstrongswan/processing/scheduler.c", "libstrongswan", "timers for rekey / retransmit"),
    ("src/libstrongswan/plugins/plugin_loader.c", "libstrongswan", "loads plugins (dlopen)"),
    ("src/libstrongswan/networking/streams/stream_unix.c", "libstrongswan", "Unix socket (swanctl <-> charon)"),
    ("src/libstrongswan/utils/capabilities.c", "libstrongswan", "drops root rights (Linux capabilities)"),
    # IKE daemon
    ("src/libcharon/daemon.c", "libcharon", "charon daemon core"),
    ("src/libcharon/sa/ikev2/tasks/ike_init.c", "libcharon", "IKE_SA_INIT / key exchange task"),
    ("src/libcharon/network/receiver.c", "libcharon", "receives IKE packets"),
    # plugins needed to run at all
    ("src/libcharon/plugins/socket_default/socket_default_socket.c", "plugin", "UDP 500/4500 socket"),
    ("src/libcharon/plugins/kernel_netlink/kernel_netlink_ipsec.c", "plugin", "installs ESP keys in the kernel (XFRM)"),
    ("src/libcharon/plugins/kernel_netlink/kernel_netlink_net.c", "plugin", "routes / addresses via netlink"),
    ("src/libcharon/plugins/vici/vici_socket.c", "plugin", "control interface for swanctl"),
    ("src/libstrongswan/plugins/openssl/openssl_kem.c", "plugin", "ML-KEM (through OpenSSL 3.5)"),
    # the program itself
    ("src/charon/charon.c", "charon", "main(): daemon, signals, user/group"),
]


# What "compiled" in pass 3 really means for some files (checked by reading the source / logs).
NOTES = {
    "src/libstrongswan/plugins/openssl/openssl_kem.c":
        "empty result: with no OpenSSL, `OPENSSL_VERSION_NUMBER` is undefined and all ML-KEM code "
        "is removed by `#if`. ESP-IDF ships mbedTLS, which has no ML-KEM",
    "src/libstrongswan/networking/streams/stream_unix.c":
        "compiles, but lwIP has no `AF_UNIX` sockets, so it fails at run time: swanctl cannot reach charon",
    "src/libcharon/plugins/vici/vici_socket.c":
        "compiles, but the VICI control socket is a Unix socket (see above)",
    "src/libstrongswan/threading/thread.c":
        "compiles with `gettid` undeclared, so linking would fail",
}


def esp_flags(pkg):
    core = next((pkg / "hardware" / "esp32").iterdir())
    sdk = core / "tools" / "sdk" / "esp32"
    plat = (core / "platform.txt").read_text(encoding="utf-8")
    pre = re.search(r"^compiler\.cpreprocessor\.flags\.esp32=(.*)$", plat, re.M).group(1)
    cfl = re.search(r"^compiler\.c\.flags\.esp32=(.*)$", plat, re.M).group(1)
    pre = pre.replace("{compiler.sdk.path}", sdk.as_posix())
    flags = pre.split() + [f"-I{sdk.as_posix()}/qio_qspi/include"] + cfl.replace("-MMD", "").split()
    flags = [f.strip('"') for f in flags]
    flags = [f for f in flags if f != "-DHAVE_CONFIG_H"]   # we include strongSwan's own config.h
    gcc = next((pkg / "tools" / "xtensa-esp32-elf-gcc").glob("*/bin/xtensa-esp32-elf-gcc.exe"), None) \
        or next((pkg / "tools" / "xtensa-esp32-elf-gcc").glob("*/bin/xtensa-esp32-elf-gcc"))
    return gcc, flags, core.name


def classify(log):
    """Short reason for the first hard error."""
    m = re.search(r"fatal error: ([^:]+): No such file or directory", log)
    if m:
        return "missing header", m.group(1).strip()
    m = re.search(r"error: unknown type name '([^']+)'", log)
    if m:
        return "unknown type", m.group(1)
    m = re.search(r"error: '([^']+)' undeclared", log)
    if m:
        return "undeclared", m.group(1)
    m = re.search(r"implicit declaration of function '([^']+)'", log)
    if m:
        return "function not in ESP-IDF", m.group(1)
    m = re.search(r"error: (.*)", log)
    return ("error", m.group(1)[:90]) if m else ("", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src", type=Path)
    ap.add_argument("--core", type=Path, default=DEFAULT_PKG)
    a = ap.parse_args()
    gcc, flags, core_ver = esp_flags(a.core)
    ver = subprocess.run([str(gcc), "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    src = a.src.resolve()
    incs = [f"-I{(src / p).as_posix()}" for p in
            (".", "src/libstrongswan", "src/libcharon", "src/libstrongswan/plugins/openssl")]
    logs = HERE / "logs"
    logs.mkdir(exist_ok=True)
    shim = HERE / "_shim_headers"          # pass 2 only: empty stand-ins for missing headers
    if shim.exists():
        for h in sorted(shim.rglob("*.h"), reverse=True):
            h.unlink()

    # config.h was generated on 64-bit Linux; the only arch-specific setting in it is
    # HAVE_INT128, which a 32-bit (Xtensa) configure would not set. Undo it so that
    # artefact does not hide the real problems.
    cfg = HERE / "_config_esp32.h"
    cfg_path = (src / "config.h").as_posix()
    cfg.write_text(f'#include "{cfg_path}"\n#undef HAVE_INT128\n', encoding="utf-8")

    # pass 3: strongSwan's `typedef const char *err_t` clashes with lwIP's
    # `typedef s8_t err_t` (the ESP32 network stack). Let lwIP declare its err_t first,
    # then rename strongSwan's: the one-line fix a port would make.
    rename = HERE / "_errt_rename.h"
    rename.write_text("#include <lwip/err.h>\n#include <lwip/sockets.h>\n"
                      "#define err_t sswan_err_t\n", encoding="utf-8")

    def compile_one(f, use_shim, rename_errt=False):
        extra = [f"-I{shim.as_posix()}"] if use_shim else []
        if rename_errt:
            extra += ["-include", rename.as_posix()]
        cmd = [str(gcc)] + flags + incs + extra + ["-include", cfg.as_posix(),
               "-Os", "-fmax-errors=400", "-c", f.as_posix(), "-o", "NUL" if gcc.suffix else "/dev/null"]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        return r.returncode, r.stdout + r.stderr

    rows, pass2, stubbed = [], [], []
    for rel, layer, purpose in FILES:
        f = src / rel
        rc, log = compile_one(f, False)
        r = type("R", (), {"returncode": rc})
        # ---- pass 2: keep stubbing missing headers until the compiler gets past them
        for _ in range(60):
            rc2, log2 = compile_one(f, True)
            m = re.search(r"fatal error: ([^:]+): No such file or directory", log2)
            if not m:
                break
            hdr = m.group(1).strip()
            (shim / hdr).parent.mkdir(parents=True, exist_ok=True)
            (shim / hdr).write_text("/* empty stub: header not in ESP-IDF */\n", encoding="utf-8")
            stubbed.append(hdr)
        rc3, log3 = compile_one(f, True, rename_errt=True)
        (logs / f"{rel.replace('/', '__')}.pass3.log").write_text(
            log3.replace(src.as_posix(), "<strongswan>"), encoding="utf-8")
        undecl = sorted(set(re.findall(r"'([A-Za-z_][A-Za-z0-9_]*)' undeclared", log2)))
        impl = sorted(set(re.findall(r"implicit declaration of function '([^']+)'", log2)))
        types = sorted(set(re.findall(r"unknown type name '([^']+)'", log2)) |
                       set(re.findall(r"storage size of '[^']+' isn't known", log2)) |
                       set(re.findall(r"field '[^']+' has incomplete type", log2)))
        pass2.append({"file": rel, "result_with_stubs": "compiled" if rc2 == 0 else "FAILED",
                      "errors": len(re.findall(r"\berror:", log2)),
                      "missing_functions": " ".join(impl), "undeclared": " ".join(undecl),
                      "type_problems": len(types),
                      "result_stubs_and_err_t_renamed": "compiled" if rc3 == 0 else "FAILED",
                      "errors_after_rename": len(re.findall(r"\berror:", log3))})
        (logs / f"{rel.replace('/', '__')}.pass2.log").write_text(
            log2.replace(src.as_posix(), "<strongswan>"), encoding="utf-8")
        name = rel.replace("/", "__")
        (logs / f"{name}.log").write_text(log.replace(src.as_posix(), "<strongswan>"), encoding="utf-8")
        n_err = len(re.findall(r"\berror:", log))
        n_implicit = len(re.findall(r"implicit declaration of function", log))
        kind, what = classify(log) if r.returncode else ("", "")
        rows.append({"file": rel, "layer": layer, "purpose": purpose,
                     "result": "compiled" if r.returncode == 0 else "FAILED",
                     "errors": n_err, "implicit_functions": n_implicit,
                     "first_problem": kind, "detail": what})
        print(f"{'ok  ' if r.returncode == 0 else 'FAIL'} {rel:70s} {kind} {what}")

    # logs: replace local absolute paths with placeholders
    for lg in logs.glob("*.log"):
        t = lg.read_text(encoding="utf-8")
        for path, tag in ((a.core.resolve().as_posix(), "<esp32-package>"), (HERE.as_posix(), "<this-folder>"),
                          (str(a.core.resolve()), "<esp32-package>"), (str(HERE), "<this-folder>")):
            t = t.replace(path, tag)
        lg.write_text(t, encoding="utf-8")

    with open(HERE / "results.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    ok = sum(r["result"] == "compiled" for r in rows)
    L = ["# strongSwan 6.1.0 source vs the ESP32 compiler", "",
         f"Compiler: `{ver}` (arduino-esp32 core {core_ver}, ESP-IDF 4.4.7), same flags as the "
         "test 6 firmware. Each file compiled on its own with `-c`. Generated by `compile_on_esp32.py`.", "",
         f"**{ok} of {len(rows)} files compiled; {len(rows) - ok} failed.**", "",
         "| File | Layer | What it does | Result | First problem |", "|---|---|---|---|---|"]
    for r in rows:
        prob = f"{r['first_problem']}: `{r['detail']}`" if r["first_problem"] else ""
        L.append(f"| `{r['file'].split('/', 1)[1]}` | {r['layer']} | {r['purpose']} | "
                 f"{'compiled' if r['result'] == 'compiled' else '**FAILED**'} | {prob} |")
    with open(HERE / "results_pass2_stubbed_headers.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(pass2[0]))
        w.writeheader()
        w.writerows(pass2)
    ok2 = sum(p["result_with_stubs"] == "compiled" for p in pass2)
    ok3 = sum(p["result_stubs_and_err_t_renamed"] == "compiled" for p in pass2)
    uniq = sorted(set(stubbed))
    allfun = sorted({x for p in pass2 for x in p["missing_functions"].split()})
    allund = sorted({x for p in pass2 for x in p["undeclared"].split()})
    L += ["", "## Pass 2: missing headers replaced by empty files", "",
          "A fatal error on a missing header hides everything behind it. In pass 2 every missing header "
          f"was replaced by an empty file (repeated until the compiler got past them: **{len(uniq)} headers**), "
          "to see what a port would hit next: functions, constants and types that ESP-IDF does not have.", "",
          f"**{ok2} of {len(pass2)} files compiled with the stubs.** Every file also hits a name clash: "
          "strongSwan's `err_t` (an error string) and lwIP's `err_t` (the ESP32 network stack's error code). "
          "Pass 3 renames strongSwan's type, which is the trivial fix a port would make.", "",
          f"**Pass 3 (stubs + `err_t` renamed): {ok3} of {len(pass2)} files compiled.**", "",
          "Headers ESP-IDF 4.4.7 lacks: " + ", ".join(f"`{h}`" for h in uniq), "",
          "| File | Pass 2: errors | Pass 3: result (errors) | Functions not in ESP-IDF (first 8) | Note |",
          "|---|---|---|---|---|"]
    for p in pass2:
        fn = p["missing_functions"].split()
        L.append(f"| `{p['file'].split('/', 1)[1]}` | {p['errors']} | "
                 f"{p['result_stubs_and_err_t_renamed']} ({p['errors_after_rename']}) | "
                 + ", ".join(f"`{x}`" for x in fn[:8]) + (" …" if len(fn) > 8 else "")
                 + f" | {NOTES.get(p['file'], '')} |")
    L += ["", f"All functions missing ({len(allfun)}): " + ", ".join(f"`{x}`" for x in allfun), "",
          f"All undeclared constants/identifiers ({len(allund)}): " + ", ".join(f"`{x}`" for x in allund)]
    (HERE / "summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"\npass 1: {ok}/{len(rows)} compiled; pass 2 (stubbed {len(uniq)} headers): {ok2}/{len(pass2)}; "
          f"pass 3 (+ err_t renamed): {ok3}/{len(pass2)}")
    print("-> summary.md, results.csv, results_pass2_stubbed_headers.csv, logs/")


if __name__ == "__main__":
    main()
