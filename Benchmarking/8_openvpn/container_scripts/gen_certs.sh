#!/bin/sh
# Small PKI with OpenSSL 3.5 for one signature algorithm:
#   gen_certs.sh <outdir> <ed25519|mldsa44>
# CA -> server cert (serverAuth) and client cert (clientAuth).
set -e
OUT=$1
ALG=$2
case "$ALG" in
  ed25519)  KEYALG=ED25519 ;;
  mldsa44)  KEYALG=ML-DSA-44 ;;
  *) echo "usage: $0 <outdir> <ed25519|mldsa44>"; exit 1 ;;
esac
mkdir -p "$OUT"
cd "$OUT"
openssl genpkey -algorithm "$KEYALG" -out ca.key 2>/dev/null
openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=PQC-Bench OpenVPN CA ($ALG)" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out ca.crt
for who in server client; do
  eku=serverAuth; [ "$who" = client ] && eku=clientAuth
  openssl genpkey -algorithm "$KEYALG" -out $who.key 2>/dev/null
  openssl req -new -key $who.key -subj "/CN=$who" -out $who.csr
  printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=$eku\n" > $who.ext
  openssl x509 -req -in $who.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \
      -extfile $who.ext -out $who.crt 2>/dev/null
  rm $who.csr $who.ext
done
rm -f ca.srl
for f in ca server client; do printf "%s.crt %s bytes (DER %s)\n" $f "$(wc -c < $f.crt)" "$(openssl x509 -in $f.crt -outform DER | wc -c)"; done
