#!/usr/bin/env python3
"""
Makes the test certificates for the TLS benchmark, for both modes:

  classical: Ed25519 keys and certificates   (same signature algorithm as Non_PQC_VPN)
  pqc:       ML-DSA-44 keys and certificates (same signature algorithm as PQC_VPN)

For each mode there is one small certificate authority (CA) that signs two certificates:
one for the laptop server and one for the ESP32. Each side only sends its own certificate
during the handshake; the CA certificate is already stored on both sides, like the
registered public keys in our VPN.

Writes:
  certs/<mode>/{ca,server,client}_cert.der and {server,client}_key.der   (used by the laptop)
  esp32_tls_bench/certs.h                                                (used by the ESP32)

These keys are for the lab benchmark only. Run from FYP/Benchmarking/5_tls_vs_vpn, after setup_wolfssl.sh (it uses laptop/build/mldsa_full_key):
    ../../.venv/bin/python make_certs.py
"""
import datetime as dt
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = Path(__file__).resolve().parent
KEYGEN = {"classical": ed25519.Ed25519PrivateKey.generate, "pqc": mldsa.MLDSA44PrivateKey.generate}


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FYP TLS benchmark"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(subject_key, subject_cn, issuer_key, issuer_cn, is_ca, serial, usage=None):
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder()
         .subject_name(name(subject_cn)).issuer_name(name(issuer_cn))
         .public_key(subject_key.public_key()).serial_number(serial)
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=not is_ca, key_cert_sign=is_ca, crl_sign=is_ca,
                                      content_commitment=False, key_encipherment=False, data_encipherment=False,
                                      key_agreement=False, encipher_only=False, decipher_only=False), critical=True))
    if usage:
        b = b.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    return b.sign(issuer_key, None).public_bytes(serialization.Encoding.DER)   # Ed25519 / ML-DSA: no separate hash


FULL_KEY_TOOL = HERE / "laptop" / "build" / "mldsa_full_key"


def key_der(key, mode):
    der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    if mode != "pqc":
        return der
    # Python writes ML-DSA keys as a 32-byte seed only. wolfSSL would then rebuild the full key
    # before every signature (extra time and about 28 KB of memory per handshake). Our VPN builds
    # the full key once at start-up and keeps it, so give TLS the full 2,560-byte key too.
    if not FULL_KEY_TOOL.exists():
        sys.exit("laptop/build/mldsa_full_key is missing: run  bash setup_wolfssl.sh  first")
    with tempfile.TemporaryDirectory() as d:
        src, dst = Path(d) / "seed.der", Path(d) / "full.der"
        src.write_bytes(der)
        subprocess.run([str(FULL_KEY_TOOL), str(src), str(dst)], check=True)
        return dst.read_bytes()


def c_array(var, data):
    rows = [", ".join(f"0x{b:02x}" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
    return f"static const unsigned char {var}[{len(data)}] = {{\n  " + ",\n  ".join(rows) + "\n};\n"


def main():
    header = ["// Made by make_certs.py: test certificates for the TLS benchmark (lab use only).",
              "#pragma once", ""]
    for mode, keygen in KEYGEN.items():
        ca_key, srv_key, cli_key = keygen(), keygen(), keygen()
        files = {
            "ca_cert": make_cert(ca_key, f"FYP test CA ({mode})", ca_key, f"FYP test CA ({mode})", True, 1),
            "server_cert": make_cert(srv_key, "laptop-gateway", ca_key, f"FYP test CA ({mode})", False, 2,
                                     ExtendedKeyUsageOID.SERVER_AUTH),
            "client_cert": make_cert(cli_key, "esp32-01", ca_key, f"FYP test CA ({mode})", False, 3,
                                     ExtendedKeyUsageOID.CLIENT_AUTH),
            "server_key": key_der(srv_key, mode),
            "client_key": key_der(cli_key, mode),
        }
        out = HERE / "certs" / mode
        out.mkdir(parents=True, exist_ok=True)
        for f, data in files.items():
            (out / f"{f}.der").write_bytes(data)
        print(f"{mode:9s}: CA {len(files['ca_cert'])} B, server cert {len(files['server_cert'])} B, "
              f"ESP32 cert {len(files['client_cert'])} B  ->  {out.relative_to(HERE)}/")
        p = mode.upper()
        header += [c_array(f"{p}_CA_CERT", files["ca_cert"]),
                   c_array(f"{p}_CLIENT_CERT", files["client_cert"]),
                   c_array(f"{p}_CLIENT_KEY", files["client_key"])]
    (HERE / "esp32_tls_bench" / "certs.h").write_text("\n".join(header))
    print("ESP32 header: esp32_tls_bench/certs.h")


if __name__ == "__main__":
    main()
