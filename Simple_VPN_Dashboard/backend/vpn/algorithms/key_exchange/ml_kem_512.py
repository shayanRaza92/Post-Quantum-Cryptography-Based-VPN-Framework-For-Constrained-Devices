"""ML-KEM-512 (NIST FIPS 203): ephemeral key encapsulation in the ML-KEM-512 mode (0x02), in
MSG 1 / MSG 2 and in every rekey. Gateway side as in MLKEM512_VPN/laptop_server/crypto_engine.py:
mlkem-native v2.0.0 via ctypes, encapsulation randomness from the OS CSPRNG."""
import ctypes
import os

from vpn.algorithms import native
from vpn.core.registry import (AlgorithmInfo, ClientKeyExchange, Family, KeyExchangeAlgorithm,
                               KeyExchangeError, KeyExchangeResult, Role)

EK, DK, CT, SS = 800, 1632, 768, 32


class MLKEM512(KeyExchangeAlgorithm):
    info = AlgorithmInfo(
        id="ml-kem-512",
        name="ML-KEM-512",
        role=Role.KEY_EXCHANGE,
        family=Family.PQC,
        standard="NIST FIPS 203",
        security="NIST security category 1",
        nist_level=1,
        sizes=(("Encapsulation key", EK), ("Decapsulation key", DK), ("Ciphertext", CT), ("Shared secret", SS)),
        library="mlkem-native (same C code as the ESP32 firmware)",
        description="Module-lattice key encapsulation (formerly CRYSTALS-Kyber), new key pair for every exchange.",
    )
    client_share_size = EK      # the device's one-time encapsulation key
    server_share_size = CT      # the gateway's ciphertext

    def availability(self):
        try:
            native.mlkem512()
            return True, None
        except native.NativeLibraryError as e:
            return False, str(e)

    def respond(self, client_share: bytes) -> KeyExchangeResult:
        """(ct, K) = ML-KEM-512.Encaps(ek). mlkem-native runs the FIPS 203 modulus check on ek."""
        if len(client_share) != EK:
            raise KeyExchangeError(f"ML-KEM-512 ek must be {EK} bytes, got {len(client_share)}")
        ct = ctypes.create_string_buffer(CT)
        ss = ctypes.create_string_buffer(SS)
        coins = os.urandom(32)                  # FIPS 203 Alg. 20 step 1: m <- B^32 from an approved RBG
        rc = native.mlkem512().PQCP_MLKEM_NATIVE_MLKEM512_enc_derand(ct, ss, bytes(client_share), coins)
        if rc != 0:
            raise KeyExchangeError(f"ML-KEM-512 encapsulation rejected the client ek (rc={rc})")
        return KeyExchangeResult(ct.raw, ss.raw)

    def initiate(self) -> ClientKeyExchange:
        lib = native.mlkem512()
        ek = ctypes.create_string_buffer(EK)
        dk = ctypes.create_string_buffer(DK)
        rc = lib.PQCP_MLKEM_NATIVE_MLKEM512_keypair_derand(ek, dk, os.urandom(64))
        if rc != 0:
            raise RuntimeError(f"ML-KEM-512 key generation failed (rc={rc})")

        def finish(ciphertext: bytes) -> bytes:
            if len(ciphertext) != CT:
                raise KeyExchangeError(f"ML-KEM-512 ciphertext must be {CT} bytes")
            ss = ctypes.create_string_buffer(SS)
            if lib.PQCP_MLKEM_NATIVE_MLKEM512_dec(ss, bytes(ciphertext), dk) != 0:
                raise KeyExchangeError("ML-KEM-512 decapsulation failed")
            return ss.raw

        return ClientKeyExchange(ek.raw, finish)


ALGORITHM = MLKEM512()
