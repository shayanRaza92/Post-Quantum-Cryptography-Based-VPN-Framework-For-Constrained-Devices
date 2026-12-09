# OpenVPN 2.7.10 vs the ESP32 compiler and the Arduino IDE

**Short answer: OpenVPN cannot be built for the ESP32.** Not one of its source files compiles as-is with the
ESP32 compiler, the Arduino IDE build stops at the first file, and even with every missing header replaced by an
empty file, only the plain helper files compile. Everything that makes it a VPN (sockets, the virtual network
device, routes, the event loop, the TLS back-end) needs Linux interfaces that the ESP32 does not have. And even
a perfect port would lose the post-quantum part: the ESP32's own TLS library (mbedTLS) has no ML-KEM and no ML-DSA.

## What was tested

| | |
|---|---|
| Source | OpenVPN 2.7.10, checksum-verified, configured on Linux twice: `--with-crypto-library=mbedtls` and `=openssl` (`get_openvpn_source.sh`) |
| Files | 20 core files + 2 crypto back-end files = 22 per combination ([openvpn_tested_files/](openvpn_tested_files/)) |
| Compiler | arduino-esp32 **3.3.12**, ESP-IDF **5.5.5**, GCC **14.2.0**, mbedTLS 3.6.6: what the Arduino IDE installs today, and the core our VPN is built with |
| mbedTLS back-end | compiled against the ESP32's *own* mbedTLS headers: the realistic "port OpenVPN to the ESP32" case |
| OpenSSL back-end | the only back-end with ML-KEM / ML-DSA (what test 8's Docker benchmark used) |

Each file is compiled on its own (`-c`) with exactly the flags an Arduino build uses:

* **Pass 1:** the file as it is.
* **Pass 2:** every header ESP-IDF lacks is replaced by an empty file (repeated until the compiler gets past
  all of them), to see what is missing *behind* the headers: functions, constants, types.

## Results

| Crypto back-end | Pass 1: compiled | Pass 2: compiled | Headers missing | Functions missing | Undeclared constants |
|---|---|---|---|---|---|
| mbedTLS | **0 / 22** | 6 / 22 | 14 | 28 | 77 |
| OpenSSL | **0 / 22** | 4 / 22 | 34 | 172 | 147 |

Per-file tables: [mbedtls](mbedtls/summary.md), [openssl](openssl/summary.md); full compiler output in
each folder's `logs/` (`<file>.pass1.log`, `<file>.pass2.log`); overview in [summary.md](summary.md).
"Functions missing" leaves out OpenVPN's own functions that only look missing because of a name clash (below).

**Pass 1: every file stops at the same line.** `syshead.h`, which every OpenVPN file includes first, includes
`<err.h>`, a BSD/Linux header that ESP-IDF does not have. So nothing compiles as-is.

**Pass 2: what compiles once the headers are faked:**

| File | What it does | Result |
|---|---|---|
| `buffer.c`, `packet_id.c`, `reliable.c`, `run_command.c` | byte buffers, replay counters, reliable control channel, script runner | compile: plain C |
| `crypto.c`, `crypto_mbedtls.c` | data-channel encryption (mbedTLS) | compile with mbedTLS; `crypto.c` fails with OpenSSL (no OpenSSL on the ESP32) |
| everything else (16 files) | TLS control channel, options, sockets, tun, routes, event loop, server | **fail** |

`run_command.c` "compiles" only because its `fork`/`exec` calls are behind `#ifdef`s; it could not run scripts on the ESP32.

**Why the rest fails** (mbedTLS back-end):

| Missing on the ESP32 | Used for | Files |
|---|---|---|
| `linux/if_tun.h`, `TUNSETIFF`, `IFF_TUN` | the virtual network device `tun0` (the whole point of a VPN client) | `tun.c` |
| `linux/netlink.h`, `rtnetlink.h`, `AF_NETLINK`, `RTM_*`, `NLMSG_*` (145 errors) | setting the tunnel's address and routes | `networking_sitnl.c`, `route.c` |
| `sys/epoll.h`, `epoll_create/ctl/wait` | the event loop | `event.c` |
| `struct in6_pktinfo`, `IN6_ARE_ADDR_EQUAL`, `in_pktinfo.ipi_spec_dst` | IPv6 and source-address handling in `socket_util.h` (included almost everywhere) | 14 files |
| `gai_strerror`, `resolv.h` | DNS error messages / resolver | `socket.c` |
| `cap-ng.h`, `prctl`, `mlockall`, `uname`, `syslog.h` | dropping privileges, locking memory, system info, logging | `platform.c`, `ssl.c` |
| `mbedtls_dhm_*`, `mbedtls_ssl_conf_dh_param_ctx` | Diffie-Hellman: switched off in ESP-IDF's mbedTLS build (`MBEDTLS_DHM_C` not set) | `ssl_mbedtls.c` |
| all of OpenSSL (`openssl/evp.h`, `ssl.h`, `x509.h`, … 20+ headers; `BIO_*`, `EVP_*`, … ~150 functions) | the OpenSSL back-end | `crypto_openssl.c`, `ssl_openssl.c` |

**A name clash, like strongSwan's.** `hash_init`, `hash_add`, `hash_lookup`, … appear "missing" in `multi.c`, but
they are OpenVPN's own functions (in its `list.c`, and `static inline` in its `list.h`): FreeRTOS's `list.h` (always
included by ESP-IDF) and OpenVPN's `list.h` use the same include guard `LIST_H`, FreeRTOS's comes first, so
OpenVPN's is silently skipped. The summaries list these separately ("hidden by name clash": 17 with mbedTLS, 28 with
OpenSSL) and do not count them as missing ESP-IDF functions. (strongSwan's clash was `err_t` with lwIP.)

## Even a full port would not be post-quantum

| | arduino-esp32 3.3.12 (ESP-IDF 5.5.5) |
|---|---|
| mbedTLS version | 3.6.6 |
| ML-KEM (key exchange) | no |
| ML-DSA (certificates) | no |
| Diffie-Hellman (`DHM`) | off |

(Searched in the ESP32's mbedTLS headers for `mlkem`, `ml_kem`, `mldsa`, `ml_dsa`, `kyber`, `dilithium`: no match.)
OpenVPN gets ML-KEM and ML-DSA only from OpenSSL 3.5, and OpenSSL alone is 5.8 MB of x86 code (4.4× the ESP32's
whole 1.31 MB app partition; see `../results/comparison.md`). Our VPN brings its own post-quantum code
(mlkem-native, mldsa-native) and its whole post-quantum firmware is 1.06 MB.

## In the Arduino IDE

[arduino_ide_attempt/](arduino_ide_attempt/): the sketch `openvpn_on_arduino` starts OpenVPN the way the command
line would (`openvpn --config client.conf`, via `start_openvpn.c`, because C++ may not call `main()`).
`prepare_sketch.py` copies OpenVPN's sources (105 `.c` files, 116 headers) and the mbedTLS `config.h` into the
sketch's `src/` folder, which the IDE compiles.

| Build (arduino-esp32 3.3.12, board `esp32:esp32:esp32`) | Result | Log |
|---|---|---|
| 1. Plain **Verify**, exactly what the IDE does | **fails** at the first file (`argv.c`): `syshead.h: fatal error: compat.h: No such file or directory` (the IDE does not know OpenVPN's include folders) | `arduino_compile_1_verify.log` |
| 2. Verify + OpenVPN's own build options (`-DHAVE_CONFIG_H`, `-I` src/openvpn, src/compat, include), as a `platform.local.txt` edit would add | **fails** at the first file: `syshead.h: fatal error: err.h: No such file or directory`, the same wall as pass 1 above | `arduino_compile_2_with_workaround.log` |

To repeat it: open the IDE, run `python prepare_sketch.py ../openvpn-2.7.10` in `arduino_ide_attempt` (forward
slashes in Git Bash), open `openvpn_on_arduino/openvpn_on_arduino.ino`, board "ESP32 Dev Module", press Verify.
Or let the script run both builds: `python prepare_sketch.py ../openvpn-2.7.10 --compile`.

## Run it yourself

You need Docker Desktop (for `configure`) and the Arduino IDE with arduino-esp32 3.x (the script uses the newest
3.x core it finds; `--core-version` to choose). In Git Bash or PowerShell, in this folder:

```bash
bash get_openvpn_source.sh                          # once: download (checksum) + configure twice -> ./openvpn-2.7.10
python compile_openvpn_on_esp32.py ./openvpn-2.7.10 # both back-ends (~2 min)
python compile_openvpn_on_esp32.py ./openvpn-2.7.10 --backend mbedtls   # one back-end
```

`get_openvpn_source.sh` is safe to run again if the network drops: the tarball download resumes and the
compiler packages are installed in a cached Docker image (`pqc-bench/openvpn-srcprep`).

To run one file by hand, use the same commands as in test 7's guide (`../../7_strongswan/esp32_compile_attempt`),
with OpenVPN's options instead of strongSwan's:
`-DHAVE_CONFIG_H -I<cfg folder with config.h> -I<tree>/src/openvpn -I<tree>/src/compat -I<tree>/include -I<tree>`,
where `config.h` is a copy of `config_mbedtls.h` or `config_openssl.h`.

## Files

| File | What it does |
|---|---|
| `get_openvpn_source.sh` | download (SHA-256 checked), configure with mbedTLS and with OpenSSL (Docker) |
| `compile_openvpn_on_esp32.py` | passes 1 and 2 for each back-end; writes the folders below |
| `mbedtls/`, `openssl/` | `summary.md`, `results.csv`, `logs/` |
| `summary.md`, `results_overview.csv` | the two back-ends side by side |
| `openvpn_tested_files/` | the 24 tested source files, both `config_*.h`, GPL text |
| `arduino_ide_attempt/` | the sketch, `prepare_sketch.py`, both IDE build logs |
