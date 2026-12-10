import sys
import textwrap

import pytest

from tests import originals
from vpn.algorithms.fixed_primitives import FIXED_PRIMITIVES
from vpn.algorithms.suites import SUITES
from vpn.core.config.originals import original_constants
from vpn.core.registry import AlgorithmRegistry, Family, RegistryError, Role, Suite
from vpn.core.registry.registry import _discover


def test_exactly_the_three_algorithms_and_two_suites(registry):
    assert {a.info.id for a in registry.algorithms(Role.AUTHENTICATION)} == {"ed25519"}
    assert {a.info.id for a in registry.algorithms(Role.KEY_EXCHANGE)} == {"x25519", "ml-kem-512"}
    assert {(s.key, s.id) for s in registry.suites()} == {("classical", 0x01), ("mlkem512", 0x02)}


def test_badges_and_security_levels(registry):
    expected = {"ed25519": (Family.CLASSICAL, None), "x25519": (Family.CLASSICAL, None),
                "ml-kem-512": (Family.PQC, 1)}
    for alg_id, (family, level) in expected.items():
        info = registry.algorithm(alg_id).info
        assert (info.family, info.nist_level) == (family, level), alg_id
        assert info.quantum_safe is (family is Family.PQC)
        assert info.to_dict()["sizes"], alg_id
    assert registry.suite_family(registry.suite("classical")) is Family.CLASSICAL
    assert registry.suite_family(registry.suite("mlkem512")) is None          # mixed: Ed25519 + ML-KEM-512


def test_displayed_sizes_match_the_implementation(registry):
    sizes = lambda alg_id: dict(registry.algorithm(alg_id).info.sizes)          # noqa: E731
    assert sizes("ed25519")["Public key"] == registry.authentication("ed25519").public_key_size == 32
    assert sizes("ed25519")["Signature"] == registry.authentication("ed25519").signature_size == 64
    assert sizes("x25519")["Public key share"] == registry.key_exchange("x25519").client_share_size == 32
    assert sizes("ml-kem-512")["Encapsulation key"] == registry.key_exchange("ml-kem-512").client_share_size == 800
    assert sizes("ml-kem-512")["Ciphertext"] == registry.key_exchange("ml-kem-512").server_share_size == 768


@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_message_sizes_equal_the_original_protocol(registry, suite):
    """No protocol change: every size computed from the registry equals the original constants."""
    o = original_constants(suite)
    m = registry.message_sizes(registry.suite(suite))
    assert m.msg1_client_hello == o["MSG1_CLIENT_HELLO_SIZE"]
    assert m.msg2_server_proof == o["MSG2_SERVER_PROOF_SIZE"]
    assert m.msg3_client_proof == o["MSG3_CLIENT_PROOF_SIZE"]
    assert m.msg4_verdict == o["MSG4_AUTH_VERDICT_SIZE"]
    assert registry.suite(suite).id == o["ALGORITHM_ID"] == originals.config_h_number(suite, "ALGORITHM_ID")


def test_message_sizes_equal_the_sequence_diagrams(registry):
    c = registry.message_sizes(registry.suite("classical")).to_dict()
    p = registry.message_sizes(registry.suite("mlkem512")).to_dict()
    assert c == {"msg1": 82, "msg2": 128, "msg3": 96, "msg4": 40, "handshake_total": 346,
                 "rekey_req": 63, "rekey_resp": 63}
    assert p == {"msg1": 850, "msg2": 864, "msg3": 96, "msg4": 40, "handshake_total": 1850,
                 "rekey_req": 831, "rekey_resp": 799}


def test_only_the_two_pairs_are_valid(registry):
    assert registry.suite_for("ed25519", "x25519").key == "classical"
    assert registry.suite_for("ed25519", "ml-kem-512").key == "mlkem512"
    assert registry.suite_for("ml-dsa-44", "ml-kem-512") is None
    assert registry.suite_by_id(0x01).key == "classical" and registry.suite_by_id(0x02).key == "mlkem512"
    assert registry.suite_by_id(0x03) is None


def test_both_suites_available_after_setup(registry):
    for suite in registry.suites():
        assert registry.suite_availability(suite) == (True, None)


def test_fixed_primitives():
    assert [p.name for p in FIXED_PRIMITIVES] == ["AES-256-GCM", "HKDF-SHA256", "HMAC-SHA256", "SHA-256"]


# ============================================================================ registration rules
def _fresh():
    r = AlgorithmRegistry()
    full = __import__("vpn.core.registry", fromlist=["default_registry"]).default_registry()
    for a in full.algorithms():
        r.register_algorithm(a)
    return r


def test_duplicate_algorithm_is_refused(registry):
    r = _fresh()
    with pytest.raises(RegistryError, match="duplicate"):
        r.register_algorithm(registry.algorithm("ed25519"))


def test_suite_rules():
    r = _fresh()
    for s in SUITES:
        r.register_suite(s)
    with pytest.raises(RegistryError, match="duplicate suite ID"):
        r.register_suite(Suite(id=0x01, key="other", name="x", authentication="ed25519", key_exchange="x25519"))
    with pytest.raises(RegistryError, match="unknown algorithm"):
        r.register_suite(Suite(id=0x09, key="rsa", name="x", authentication="rsa-3072", key_exchange="x25519"))
    with pytest.raises(RegistryError, match="not a key exchange"):
        r.register_suite(Suite(id=0x09, key="bad", name="x", authentication="ed25519", key_exchange="ed25519"))


def test_wrong_role_in_info_is_refused(registry):
    class Confused(type(registry.algorithm("ed25519"))):
        info = registry.algorithm("x25519").info            # key-exchange info on a signature class
    with pytest.raises(RegistryError, match="role"):
        AlgorithmRegistry().register_algorithm(Confused())


def test_a_new_algorithm_is_one_file(tmp_path, monkeypatch):
    """Adding an algorithm = dropping one file in the package: discovery picks it up unchanged."""
    pkg = tmp_path / "extra_algorithms"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "toy_sig.py").write_text(textwrap.dedent('''
        from vpn.core.registry import AlgorithmInfo, Family, Role, SignatureAlgorithm, SigningIdentity
        class ToySig(SignatureAlgorithm):
            info = AlgorithmInfo(id="toy-sig", name="Toy", role=Role.AUTHENTICATION, family=Family.CLASSICAL,
                                 standard="none", security="none", nist_level=None, sizes=(("Signature", 1),),
                                 library="test")
            public_key_size = 1
            signature_size = 1
            def identity_from_seed(self, seed):
                return SigningIdentity(self.info.id, b"\\x01", lambda m: b"\\x00")
            def verify(self, public_key, message, signature):
                return signature == b"\\x00"
        ALGORITHM = ToySig()
    '''))
    monkeypatch.syspath_prepend(str(tmp_path))
    found = list(_discover("extra_algorithms"))
    assert [a.info.id for a in found] == ["toy-sig"]
    r = _fresh()
    r.register_algorithm(found[0])
    assert r.suite_for("toy-sig", "x25519") is None          # not selectable until listed in suites.py
    sys.modules.pop("extra_algorithms.toy_sig", None)
    sys.modules.pop("extra_algorithms", None)
