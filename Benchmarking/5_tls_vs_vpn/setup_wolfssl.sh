#!/usr/bin/env bash
# Gets wolfSSL and builds both ends of the TLS benchmark with the same settings
# (wolfssl_config/user_settings.h):
#   1. downloads wolfSSL 5.9.4 into third_party/ (checked against a fixed SHA-256)
#   2. builds the laptop programs in laptop/build/: tls_server, tls_selftest_client, mldsa_full_key
#   3. installs wolfSSL as an Arduino library in ~/Arduino/libraries/wolfssl
#
# Run from FYP/Benchmarking/5_tls_vs_vpn:   bash setup_wolfssl.sh
# Only step 2:  bash setup_wolfssl.sh laptop      Only step 3:  bash setup_wolfssl.sh arduino
set -euo pipefail
cd "$(dirname "$0")"

VERSION=5.9.4-stable
SHA256=7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57
WS=third_party/wolfssl-$VERSION
SETTINGS=wolfssl_config/user_settings.h
ARDUINO_LIBS=${ARDUINO_LIBS:-$HOME/Arduino/libraries}
WHAT=${1:-all}

# ---- 1. download ----
if [ ! -d "$WS" ]; then
    mkdir -p third_party
    echo "Downloading wolfSSL $VERSION ..."
    curl -fsSL -o third_party/wolfssl.tar.gz \
        "https://github.com/wolfSSL/wolfssl/archive/refs/tags/v$VERSION.tar.gz"
    echo "$SHA256  third_party/wolfssl.tar.gz" | sha256sum -c -
    tar xzf third_party/wolfssl.tar.gz -C third_party
    rm third_party/wolfssl.tar.gz
fi

# ---- 2. laptop programs ----
if [ "$WHAT" = all ] || [ "$WHAT" = laptop ]; then
    echo "Building the laptop server and self-test client ..."
    mkdir -p laptop/build/obj
    CFLAGS="-O2 -DWOLFSSL_USER_SETTINGS -Iwolfssl_config -I$WS -w"
    SRCS="$WS/src/internal.c $WS/src/wolfio.c $WS/src/keys.c $WS/src/ssl.c $WS/src/tls.c $WS/src/tls13.c"
    for f in "$WS"/wolfcrypt/src/*.c; do
        case "$(basename "$f")" in misc.c|evp.c) ;; *) SRCS="$SRCS $f" ;; esac
    done
    OBJS=""
    for f in $SRCS; do
        o="laptop/build/obj/$(basename "${f%.c}").o"
        gcc $CFLAGS -c "$f" -o "$o" &
        OBJS="$OBJS $o"
    done
    wait
    rm -f laptop/build/libwolfssl_fyp.a
    ar rcs laptop/build/libwolfssl_fyp.a $OBJS
    for p in tls_server tls_selftest_client mldsa_full_key; do
        gcc $CFLAGS -Ilaptop "laptop/$p.c" laptop/build/libwolfssl_fyp.a -lpthread -lm -o "laptop/build/$p"
    done
    echo "  -> laptop/build/tls_server, tls_selftest_client, mldsa_full_key"
fi

# ---- 3. Arduino library ----
if [ "$WHAT" = all ] || [ "$WHAT" = arduino ]; then
    echo "Making the wolfSSL Arduino library ..."
    ( cd "$WS/IDE/ARDUINO" && rm -rf wolfssl && bash ./wolfssl-arduino.sh > /dev/null )
    cp "$SETTINGS" "$WS/IDE/ARDUINO/wolfssl/src/user_settings.h"
    # On ESP32 chips (Xtensa), wolfSSL always switches X25519/Ed25519 to its "small" code, which is
    # about 30-40 times slower (356 ms per X25519 operation, measured). Let user_settings.h turn this
    # off with FYP_FAST_25519, so wolfSSL uses its normal code, as on every other chip. See the README.
    S_H="$WS/IDE/ARDUINO/wolfssl/src/wolfssl/wolfcrypt/settings.h"
    [ "$(grep -c '^#if defined(__xtensa__)$' "$S_H")" = 1 ] || { echo "settings.h changed: cannot apply the Xtensa patch"; exit 1; }
    sed -i 's/^#if defined(__xtensa__)$/#if defined(__xtensa__) \&\& !defined(FYP_FAST_25519)/' "$S_H"
    if [ -e "$ARDUINO_LIBS/wolfssl" ] && [ ! -f "$ARDUINO_LIBS/wolfssl/.fyp_tls_benchmark" ]; then
        echo "  $ARDUINO_LIBS/wolfssl already exists and was not made by this script."
        echo "  Move it away first (it would be replaced), then run this again."
        exit 1
    fi
    rm -rf "$ARDUINO_LIBS/wolfssl"
    mkdir -p "$ARDUINO_LIBS"
    cp -r "$WS/IDE/ARDUINO/wolfssl" "$ARDUINO_LIBS/wolfssl"
    touch "$ARDUINO_LIBS/wolfssl/.fyp_tls_benchmark"
    echo "  -> $ARDUINO_LIBS/wolfssl (with our user_settings.h)"
fi
echo "Done."
