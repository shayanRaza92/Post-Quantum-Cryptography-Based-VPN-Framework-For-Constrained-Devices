#!/bin/sh
# Creates a tiny Ed25519 PKI with strongSwan's own `pki` tool:
#   CA -> gateway cert (SAN 172.30.0.10) and client cert (SAN 172.30.0.20).
# Ed25519 is used because strongSwan 6.1 has no ML-DSA signature support
# (checked: `pki --gen --type` only offers rsa|ecdsa|ed25519|ed448).
set -e
OUT=${1:-/certs}
GW_IP=${2:-172.30.0.10}
CL_IP=${3:-172.30.0.20}
mkdir -p "$OUT"
cd "$OUT"
pki --gen --type ed25519 --outform pem > caKey.pem
pki --self --ca --lifetime 3650 --in caKey.pem --type ed25519 \
    --dn "CN=PQC-Bench CA" --outform pem > caCert.pem
for who in gw cl; do
  ip=$GW_IP; [ "$who" = cl ] && ip=$CL_IP
  pki --gen --type ed25519 --outform pem > ${who}Key.pem
  pki --req --type priv --in ${who}Key.pem --dn "CN=$ip" --san "$ip" --outform pem > ${who}Req.pem
  pki --issue --cacert caCert.pem --cakey caKey.pem --type pkcs10 --in ${who}Req.pem \
      --lifetime 365 --san "$ip" --flag serverAuth --outform pem > ${who}Cert.pem
  rm ${who}Req.pem
done
ls -l "$OUT"
