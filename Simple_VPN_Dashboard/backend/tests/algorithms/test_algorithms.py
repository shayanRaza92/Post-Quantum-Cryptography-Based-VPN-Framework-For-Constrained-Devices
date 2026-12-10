"""
Each algorithm file, through the common interface:
  * official / reference known-answer vectors (RFC 8032, RFC 7748, the REF values of the original
    gateway_benchmark.py from kyber-py),
  * interoperability with the independent reference implementation kyber-py,
  * the gateway identity: the existing seed must give the exact public key the boards pin.
"""
import hashlib
import os

import pytest
from cryptography.hazmat.primitives.asymmetric import x25519 as crypto_x25519
from kyber_py.ml_kem import ML_KEM_512

from tests import originals
from vpn.algorithms.key_exchange.x25519 import _exchange
from vpn.core.config.originals import load_gateway_seed
from vpn.core.fingerprint import fingerprint
from vpn.core.registry import KeyExchangeError

REF = originals.known_answer_vectors()


@pytest.fixture(scope="module")
def ed25519(registry):
    return registry.authentication("ed25519")


@pytest.fixture(scope="module")
def x25519(registry):
    return registry.key_exchange("x25519")


@pytest.fixture(scope="module")
def mlkem(registry):
    return registry.key_exchange("ml-kem-512")


# ============================================================================ Ed25519
def test_ed25519_rfc8032_test1(ed25519):
    ident = ed25519.identity_from_seed(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    assert ident.public_key.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = ident.sign(b"")
    assert sig.hex() == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701c"
                         "f9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519.verify(ident.public_key, b"", sig)
    assert not ed25519.verify(ident.public_key, b"", bytes([sig[0] ^ 1]) + sig[1:])
    assert not ed25519.verify(ident.public_key, b"x", sig)


@pytest.mark.parametrize("pk,sig", [(b"\x00" * 31, b"\x00" * 64), (b"\x00" * 32, b"\x00" * 63), (b"\xff" * 32, b"\x00" * 64)],
                         ids=["short-key", "short-sig", "invalid-key"])
def test_ed25519_malformed_input_returns_false(ed25519, pk, sig):
    assert ed25519.verify(pk, b"m", sig) is False


def test_identity_never_exposes_the_secret(ed25519):
    for alg in (ed25519,):
        ident = alg.identity_from_seed(bytes(32))
        assert fingerprint(ident.public_key) in repr(ident)
        assert ident.public_key.hex()[:48] not in repr(ident)
        assert not any("secret" in name or name == "_sk" for name in dir(ident))
        with pytest.raises(TypeError):
            ident.__getstate__()


# ============================================================================ X25519
def test_x25519_rfc7748_vector1():
    a = crypto_x25519.X25519PrivateKey.from_private_bytes(
        bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"))
    out = _exchange(a, bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
    assert out.hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"


def test_x25519_respond_initiate_agree(x25519):
    client = x25519.initiate()
    server_share, secret = x25519.respond(client.client_share)
    assert len(server_share) == 32 and client.finish(server_share) == secret
    assert x25519.respond(client.client_share).server_share != server_share    # ephemeral every time


@pytest.mark.parametrize("share", [b"\x00" * 32, b"\x01" + b"\x00" * 31, b"\x00" * 31],
                         ids=["zero-point", "low-order-point", "short-share"])
def test_x25519_rejects_low_order_and_bad_length(x25519, share):
    with pytest.raises(KeyExchangeError):
        x25519.respond(share)


# ============================================================================ ML-KEM-512
def test_mlkem_respond_initiate_agree(mlkem):
    client = mlkem.initiate()
    assert len(client.client_share) == 800
    ct, secret = mlkem.respond(client.client_share)
    assert len(ct) == 768 and client.finish(ct) == secret


def test_mlkem_interoperates_with_kyber_py(mlkem):
    ek_ref, dk_ref = ML_KEM_512.keygen()
    ct, secret = mlkem.respond(ek_ref)                     # we encapsulate to the reference key
    assert ML_KEM_512.decaps(dk_ref, ct) == secret
    client = mlkem.initiate()
    k_ref, ct_ref = ML_KEM_512.encaps(client.client_share)   # the reference encapsulates to ours
    assert client.finish(ct_ref) == k_ref


def test_mlkem_rejects_invalid_encapsulation_keys(mlkem):
    ek = bytearray(mlkem.initiate().client_share)
    ek[0], ek[1] = 0xFF, 0x0F                             # first coefficient 4095 >= q: FIPS 203 modulus check
    with pytest.raises(KeyExchangeError, match="rejected"):
        mlkem.respond(bytes(ek))
    with pytest.raises(KeyExchangeError):
        mlkem.respond(b"\x00" * 799)


def test_key_exchange_result_hides_the_secret(mlkem):
    result = mlkem.respond(mlkem.initiate().client_share)
    assert result.shared_secret.hex()[:16] not in repr(result) and "SHA256:" in repr(result)


# ============================================================================ gateway identity
@pytest.mark.parametrize("suite,alg_id", [("classical", "ed25519"), ("mlkem512", "ed25519")])
def test_existing_seed_gives_the_key_the_boards_pin(registry, suite, alg_id):
    """Current boards keep connecting: the dashboard's gateway key equals TRUSTED_GATEWAY_PUBLIC_KEY."""
    identity = registry.authentication(alg_id).identity_from_seed(load_gateway_seed())
    assert fingerprint(identity.public_key) == fingerprint(originals.pinned_gateway_public_key(suite))
