"""Phase 2: SA bound to the handshake, checked against an independent RFC 5869 HKDF."""
import hashlib
import os
import struct

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vpn.core.config.protocol import REKEY_INFO
from vpn.core.events import Phase
from vpn.phases.security_association import (derive_rekeyed_session_key, derive_security_association,
                                             handshake_hash, report_installed)
from tests.phases.conftest import assert_no_secret_in_events


def hkdf(salt, ikm, info):
    return HKDF(hashes.SHA256(), 32, salt=salt, info=info).derive(ikm)


def test_handshake_hash_formula():
    parts = [os.urandom(n) for n in (850, 3220, 2452, 40, 1312, 1312)]
    assert handshake_hash(*parts) == hashlib.sha256(b"VPN-v1|SA-BIND|" + b"".join(parts)).digest()


@pytest.mark.parametrize("epoch", [0, 1, 7, 2**32 - 1])
def test_sa_keys_are_hkdf_of_th_and_k_session(epoch):
    th, k = os.urandom(32), os.urandom(32)
    sa = derive_security_association(th, k, epoch)
    ep = struct.pack(">I", epoch)
    assert sa.k_c2s == hkdf(th, k, b"VPN-v1|SA|C2S" + ep)
    assert sa.k_s2c == hkdf(th, k, b"VPN-v1|SA|S2C" + ep)
    assert sa.spi == struct.unpack(">I", hkdf(th, k, b"VPN-v1|SA|SPI" + ep)[:4])[0]
    assert sa.epoch == epoch and sa.spi_hex == f"0x{sa.spi:08X}"


def test_every_input_changes_the_sa():
    th, k = os.urandom(32), os.urandom(32)
    base = derive_security_association(th, k, 0)
    for other in (derive_security_association(os.urandom(32), k, 0), derive_security_association(th, os.urandom(32), 0),
                  derive_security_association(th, k, 1)):
        assert other.k_c2s != base.k_c2s and other.k_s2c != base.k_s2c
    assert base.k_c2s != base.k_s2c
    with pytest.raises(ValueError):
        derive_security_association(th[:31], k, 0)


def test_rekeyed_session_key_formula():
    old, ss = os.urandom(32), os.urandom(32)
    assert derive_rekeyed_session_key(old, ss, 3) == hkdf(old, ss, REKEY_INFO + struct.pack(">I", 3))


def test_sa_never_shows_keys(make_ctx, bus):
    th, k = os.urandom(32), os.urandom(32)
    sa = derive_security_association(th, k, 0)
    report_installed(make_ctx(), sa, th)
    report_installed(make_ctx(), derive_security_association(th, k, 1), th, replaced=sa)
    evs = bus.recent(phase=Phase.SECURITY_ASSOCIATION)
    assert sa.spi_hex in evs[0].message and "->" in evs[1].message
    assert "k_c2s_fingerprint" in evs[0].details and evs[0].diagram_phase == 2
    assert sa.k_c2s.hex()[:16] not in repr(sa)
    assert_no_secret_in_events(bus, th, k, sa.k_c2s, sa.k_s2c)
    with pytest.raises(TypeError):
        sa.__getstate__()
