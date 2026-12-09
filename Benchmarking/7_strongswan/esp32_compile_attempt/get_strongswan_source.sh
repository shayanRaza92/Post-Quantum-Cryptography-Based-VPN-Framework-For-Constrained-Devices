#!/usr/bin/env bash
# Downloads and configures the exact strongSwan 6.1.0 source tree that
# compile_on_esp32.py was run on. Needs Docker (the configure step runs in a
# throw-away alpine:edge container, because strongSwan's build system only
# supports Linux/BSD/macOS hosts).
#
#   ./get_strongswan_source.sh [output dir]      (default: ./strongswan-6.1.0)
#   python compile_on_esp32.py ./strongswan-6.1.0
#
# The tree is ~55 MB and is gitignored; only the 20 tested files are kept in
# strongswan_tested_files/ for reference.
set -euo pipefail
export MSYS_NO_PATHCONV=1          # Git Bash: do not rewrite /root/... paths

OUT=${1:-./strongswan-6.1.0}
VER=6.1.0
SHA256=fe6c97481298767213cfc2e9a1da29fdd8018d481ff4cb9cf0283099654f20d4   # measured 6 Dec 2026
MD5=c789d4f7389057b6c99860bf1e52ed1e                                        # published by strongswan.org
NAME=pqc-sswan-srcprep

if [ -e "$OUT" ]; then echo "$OUT already exists; remove it or pass another path"; exit 1; fi
docker rm -f "$NAME" >/dev/null 2>&1 || true

docker run --name "$NAME" alpine:edge sh -c "
  set -e
  apk add -q build-base wget linux-headers pkgconf >/dev/null
  cd /root
  wget -q https://download.strongswan.org/strongswan-$VER.tar.bz2
  echo '$SHA256  strongswan-$VER.tar.bz2' | sha256sum -c -
  echo '$MD5  strongswan-$VER.tar.bz2'    | md5sum -c -
  tar xjf strongswan-$VER.tar.bz2
  cd strongswan-$VER
  # the plugin set the benchmark containers use (minus OpenSSL, which ESP-IDF does not have)
  ./configure --disable-defaults --enable-charon --enable-swanctl --enable-vici \
      --enable-kernel-netlink --enable-socket-default --enable-nonce --enable-random \
      --enable-x509 --enable-pubkey --enable-pem > /root/configure.log 2>&1
  test -f config.h && echo 'configure ok: config.h created'
"
docker cp "$NAME:/root/strongswan-$VER" "$OUT"
docker rm "$NAME" >/dev/null
echo "source ready in $OUT"
echo "next: python compile_on_esp32.py \"$OUT\""
