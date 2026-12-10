"""Phase 1, key exchange: HKDF-SHA256 / HMAC tags checked against an independent RFC 5869 implementation."""
import os

import pytest
from cryptography.hazmat.primitives import hashes, hmac as c_hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vpn.core.config.protocol import CLIENT_CONFIRM_LABEL, KEY_DERIVATION_INFO
from vpn.core.events import Phase, Status
from vpn.core.registry import KeyExchangeError
from vpn.phases.key_exchange import KeyExchangeStep, confirmation_tag, derive_session_keys, hkdf_salt
from tests.phases.conftest import assert_no_secret_in_events


def test_session_keys_are_rfc5869_hkdf():
    ss, n_cli, n_srv = os.urandom(32), os.urandom(32), os.urandom(32)
    okm = HKDF(hashes.SHA256(), 64, salt=hkdf_salt(n_cli, n_srv), info=KEY_DERIVATION_INFO).derive(ss)
    keys = derive_session_keys(ss, n_cli, n_srv)
    assert keys.k_confirm + keys.k_session == okm
    assert keys.k_confirm.hex()[:16] not in repr(keys)
    with pytest.raises(TypeError):
        keys.__getstate__()


def test_confirmation_tag_is_hmac_sha256():
    k, h = os.urandom(32), os.urandom(32)
    mac = c_hmac.HMAC(k, hashes.SHA256())
    mac.update(CLIENT_CONFIRM_LABEL + h)
    assert confirmation_tag(k, CLIENT_CONFIRM_LABEL, h) == mac.finalize()


@pytest.mark.parametrize("suite,kex_id", [("classical", "x25519"), ("mlkem512", "ml-kem-512")])
def test_step_reports_fingerprints_only(registry, make_ctx, bus, suite, kex_id):
    alg = registry.key_exchange(kex_id)
    step, ctx = KeyExchangeStep(alg), make_ctx(suite, device="esp32-01")
    client = alg.initiate()
    result = step.respond(ctx, client.client_share)
    secret = client.finish(result.server_share)
    assert secret == result.shared_secret
    keys = step.derive(ctx, secret, os.urandom(32), os.urandom(32))
    evs = bus.recent(phase=Phase.KEY_EXCHANGE)
    assert [e.status for e in evs] == [Status.OK, Status.OK]
    assert evs[0].bytes == alg.server_share_size and evs[0].algorithm == alg.info.name
    assert "shared_secret_fingerprint" in evs[0].details and "k_session_fingerprint" in evs[1].details
    assert_no_secret_in_events(bus, secret, keys.k_confirm, keys.k_session, client.client_share, result.server_share)


@pytest.mark.parametrize("suite,kex_id,bad", [("classical", "x25519", b"\x00" * 32),
                                             ("mlkem512", "ml-kem-512", b"\xff" * 800)], ids=["x25519", "ml-kem-512"])
def test_step_reports_rejected_share(registry, make_ctx, bus, suite, kex_id, bad):
    with pytest.raises(KeyExchangeError):
        KeyExchangeStep(registry.key_exchange(kex_id)).respond(make_ctx(suite), bad)
    (ev,) = bus.recent(phase=Phase.KEY_EXCHANGE)
    assert ev.status is Status.FAIL and "rejected" in ev.message
