"""
Loads the ML-KEM-512 C library (built by build_native_libs.sh from the same mlkem-native sources as
the ESP32 firmware) through ctypes. Function signatures are the ones declared in
MLKEM512_VPN/laptop_server/crypto_engine.py.

The library is loaded on first use, not at import: the classical mode keeps working (and the
dashboard can say "run setup.sh") when it has not been built yet.
"""
import ctypes
import os
import sys
import threading
from pathlib import Path

LIB_DIR = Path(os.environ.get("VPN_NATIVE_LIB_DIR", Path(__file__).resolve().parent / "lib"))
EXT = {"darwin": "dylib", "win32": "dll"}.get(sys.platform, "so")
MLKEM512_PATH = LIB_DIR / f"libmlkem512.{EXT}"

_lock = threading.Lock()
_cache = {}

c_buf = ctypes.c_char_p


class NativeLibraryError(RuntimeError):
    pass


def _load(path: Path, declare) -> ctypes.CDLL:
    with _lock:
        if path not in _cache:
            if not path.exists():
                raise NativeLibraryError(f"{path.name} not built (run setup.sh)")
            lib = ctypes.CDLL(str(path))
            declare(lib)
            _cache[path] = lib
        return _cache[path]


def _declare_mlkem512(lib):
    # int enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t coins[32])
    lib.PQCP_MLKEM_NATIVE_MLKEM512_enc_derand.argtypes = [c_buf, c_buf, c_buf, c_buf]
    lib.PQCP_MLKEM_NATIVE_MLKEM512_enc_derand.restype = ctypes.c_int
    # int keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t coins[64])
    lib.PQCP_MLKEM_NATIVE_MLKEM512_keypair_derand.argtypes = [c_buf, c_buf, c_buf]
    lib.PQCP_MLKEM_NATIVE_MLKEM512_keypair_derand.restype = ctypes.c_int
    # int dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
    lib.PQCP_MLKEM_NATIVE_MLKEM512_dec.argtypes = [c_buf, c_buf, c_buf]
    lib.PQCP_MLKEM_NATIVE_MLKEM512_dec.restype = ctypes.c_int


def mlkem512() -> ctypes.CDLL:
    return _load(MLKEM512_PATH, _declare_mlkem512)
