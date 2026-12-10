import re

import pytest

from vpn.core.events import Event, Phase
from vpn.core.fingerprint import fingerprint, is_fingerprint


def test_format_and_determinism():
    fp = fingerprint(b"\x00" * 32)
    assert re.fullmatch(r"SHA256:[0-9a-f]{4}(:[0-9a-f]{4}){3}", fp)
    assert fp == fingerprint(bytearray(32)) == fingerprint(memoryview(bytes(32)))
    assert fp != fingerprint(b"\x00" * 31 + b"\x01")
    assert is_fingerprint(fp)


def test_is_the_start_of_sha256():
    # SHA-256("abc") = ba7816bf 8f01cfea ... (FIPS 180-4)
    assert fingerprint(b"abc") == "SHA256:ba78:16bf:8f01:cfea"
    assert fingerprint(b"abc", hex_chars=8) == "SHA256:ba78:16bf"


@pytest.mark.parametrize("bad", ["text", 123, None, [1, 2]])
def test_only_bytes(bad):
    with pytest.raises(TypeError):
        fingerprint(bad)


@pytest.mark.parametrize("n", [0, 4, 6, 66])
def test_length_limits(n):
    with pytest.raises(ValueError):
        fingerprint(b"x", hex_chars=n)


def test_even_full_length_fingerprints_pass_the_event_leak_guard():
    fp = fingerprint(b"k" * 32, hex_chars=64)
    Event(phase=Phase.HANDSHAKE, message=f"K_session {fp}", details={"k": fp})   # must not raise


def test_is_fingerprint_rejects_other_strings():
    assert not is_fingerprint("ba7816bf8f01cfea")
    assert not is_fingerprint(b"SHA256:ba78:16bf")
