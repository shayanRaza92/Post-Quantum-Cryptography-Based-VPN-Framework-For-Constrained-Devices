#!/usr/bin/env bash
# Downloads OpenVPN 2.7.10 and configures it twice (OpenVPN's build system needs a
# Unix host, so `configure` runs in an alpine:edge container):
#   config_openssl.h  - OpenSSL crypto backend (the only one with ML-KEM / ML-DSA)
#   config_mbedtls.h  - mbedTLS crypto backend (the library the ESP32 ships)
# compile_openvpn_on_esp32.py then compiles OpenVPN's .c files with the ESP32 compiler
# against each of them.
#
#   bash get_openvpn_source.sh [output dir]       (default: ./openvpn-2.7.10)
#
# Robust on a slow / flaky connection: the tarball is fetched on the host with curl
# (resumable), and the compiler + headers are installed in a small builder image whose
# layer Docker caches, so a failed `apk add` is simply retried by running this again.
set -euo pipefail
export MSYS_NO_PATHCONV=1          # Git Bash: do not rewrite /work/... paths

OUT=${1:-./openvpn-2.7.10}
VER=2.7.10
TGZ=openvpn-$VER.tar.gz
URL=https://swupdate.openvpn.org/community/releases/$TGZ
SHA256=0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63   # measured 6 Dec 2026
IMG=pqc-bench/openvpn-srcprep
NAME=pqc-ovpn-srcprep
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -e "$OUT/src/openvpn" ]; then echo "$OUT already exists; remove it or pass another path"; exit 1; fi

# 1) tarball, on the host
cd "$HERE"
for i in 1 2 3 4 5; do
  curl -fL --retry 5 -C - -o "$TGZ" "$URL" && break || { echo "download failed, retry $i"; sleep 5; }
done
echo "$SHA256  $TGZ" | sha256sum -c -
cd - >/dev/null

# 2) builder image (cached after the first success)
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  for i in 1 2 3; do
    printf 'FROM alpine:edge\nRUN apk add --no-progress build-base linux-headers pkgconf openssl-dev mbedtls-dev libcap-ng-dev\n' \
      | docker build -t "$IMG" - && break || { echo "apk failed (network), retry $i"; sleep 10; }
  done
  docker image inspect "$IMG" >/dev/null 2>&1 || { echo "could not build $IMG; run this script again"; exit 1; }
fi

# 3) unpack + configure twice in the container
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run --name "$NAME" -v "$HERE/$TGZ:/work/$TGZ:ro" "$IMG" sh -c "
  set -e
  cd /root
  tar xzf /work/$TGZ
  cd openvpn-$VER
  OPTS='--disable-lzo --disable-lz4 --disable-plugins --disable-dco --disable-pkcs11'
  ./configure \$OPTS --with-crypto-library=openssl > configure_openssl.log 2>&1
  cp config.h config_openssl.h && echo 'configure (OpenSSL) ok'
  ./configure \$OPTS --with-crypto-library=mbedtls > configure_mbedtls.log 2>&1 \
     && cp config.h config_mbedtls.h && echo 'configure (mbedTLS) ok' \
     || { echo 'configure (mbedTLS) FAILED, last lines:'; tail -5 configure_mbedtls.log; }
  rm -f config.h
"
docker cp "$NAME:/root/openvpn-$VER" "$OUT"
docker rm "$NAME" >/dev/null
echo "source ready in $OUT"
echo "next: python compile_openvpn_on_esp32.py \"$OUT\""
