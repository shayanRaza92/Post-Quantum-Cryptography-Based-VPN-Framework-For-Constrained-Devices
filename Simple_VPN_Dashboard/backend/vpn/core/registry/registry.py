"""
The algorithm registry: every algorithm and suite the gateway knows, found automatically.

Adding an algorithm = adding ONE file to vpn/algorithms/authentication/ or
vpn/algorithms/key_exchange/ that defines `ALGORITHM = MyAlgorithm()`. To make it selectable,
list the pair it belongs to in vpn/algorithms/suites.py. Nothing else changes: the gateway,
the API and the dashboard read everything (names, badges, sizes, message sizes) from here.
"""
from __future__ import annotations

import importlib
import pkgutil
from functools import lru_cache
from typing import Dict, Iterable, List, Optional

from ..config import protocol as P
from .base import (Algorithm, Family, KeyExchangeAlgorithm, MessageSizes, Role,
                   SignatureAlgorithm, Suite)


class RegistryError(Exception):
    pass


class AlgorithmRegistry:
    def __init__(self):
        self._algorithms: Dict[str, Algorithm] = {}
        self._suites: Dict[str, Suite] = {}

    # ------------------------------------------------------------------ registration
    def register_algorithm(self, algorithm: Algorithm) -> None:
        if not isinstance(algorithm, (SignatureAlgorithm, KeyExchangeAlgorithm)):
            raise RegistryError(f"{algorithm!r} is neither a SignatureAlgorithm nor a KeyExchangeAlgorithm")
        info = algorithm.info
        expected = Role.AUTHENTICATION if isinstance(algorithm, SignatureAlgorithm) else Role.KEY_EXCHANGE
        if info.role is not expected:
            raise RegistryError(f"{info.id}: info.role is {info.role.value}, but the class is a {expected.value} algorithm")
        if info.id in self._algorithms:
            raise RegistryError(f"duplicate algorithm id {info.id!r}")
        self._algorithms[info.id] = algorithm

    def register_suite(self, suite: Suite) -> None:
        if suite.key in self._suites:
            raise RegistryError(f"duplicate suite key {suite.key!r}")
        if not 0 <= suite.id <= 0xFF:
            raise RegistryError(f"suite {suite.key}: ID must fit in one byte")
        if any(s.id == suite.id for s in self._suites.values()):
            raise RegistryError(f"duplicate suite ID 0x{suite.id:02X}")
        self.authentication(suite.authentication)      # raise if missing or of the wrong role
        self.key_exchange(suite.key_exchange)
        self._suites[suite.key] = suite

    # ------------------------------------------------------------------ algorithms
    def algorithm(self, algorithm_id: str) -> Algorithm:
        try:
            return self._algorithms[algorithm_id]
        except KeyError:
            raise RegistryError(f"unknown algorithm {algorithm_id!r}") from None

    def authentication(self, algorithm_id: str) -> SignatureAlgorithm:
        alg = self.algorithm(algorithm_id)
        if not isinstance(alg, SignatureAlgorithm):
            raise RegistryError(f"{algorithm_id!r} is not an authentication algorithm")
        return alg

    def key_exchange(self, algorithm_id: str) -> KeyExchangeAlgorithm:
        alg = self.algorithm(algorithm_id)
        if not isinstance(alg, KeyExchangeAlgorithm):
            raise RegistryError(f"{algorithm_id!r} is not a key exchange algorithm")
        return alg

    def algorithms(self, role: Optional[Role] = None) -> List[Algorithm]:
        return [a for a in self._algorithms.values() if role is None or a.info.role is Role(role)]

    # ------------------------------------------------------------------ suites
    def suites(self) -> List[Suite]:
        return list(self._suites.values())

    def suite(self, key: str) -> Suite:
        try:
            return self._suites[key]
        except KeyError:
            raise RegistryError(f"unknown suite {key!r}") from None

    def suite_by_id(self, suite_id: int) -> Optional[Suite]:
        return next((s for s in self._suites.values() if s.id == suite_id), None)

    def suite_for(self, authentication_id: str, key_exchange_id: str) -> Optional[Suite]:
        """The suite for an authentication + key exchange pair, or None if the pair is not valid."""
        return next((s for s in self._suites.values()
                     if s.authentication == authentication_id and s.key_exchange == key_exchange_id), None)

    def suite_family(self, suite: Suite) -> Optional[Family]:
        """CLASSICAL or PQC when both algorithms share a family; None for a mixed pair."""
        a = self.authentication(suite.authentication).info.family
        k = self.key_exchange(suite.key_exchange).info.family
        return a if a is k else None

    def suite_availability(self, suite: Suite):
        """(True, None) if both algorithms are usable now; else (False, reason)."""
        for alg in (self.authentication(suite.authentication), self.key_exchange(suite.key_exchange)):
            ok, reason = alg.availability()
            if not ok:
                return False, f"{alg.info.name}: {reason}"
        return True, None

    def message_sizes(self, suite: Suite) -> MessageSizes:
        """Wire size of every message of the sequence diagram for this suite."""
        sig = self.authentication(suite.authentication)
        kex = self.key_exchange(suite.key_exchange)
        rekey_overhead = P.FRAME_OVERHEAD + P.REKEY_EPOCH_SIZE
        return MessageSizes(
            msg1_client_hello=P.MSG1_HEADER_LENGTH + kex.client_share_size,
            msg2_server_proof=P.CHALLENGE_NONCE_LENGTH + kex.server_share_size + sig.signature_size,
            msg3_client_proof=sig.signature_size + P.KEY_CONFIRM_LENGTH,
            msg4_verdict=P.MSG4_SIZE,
            rekey_request_frame=rekey_overhead + kex.client_share_size,
            rekey_response_frame=rekey_overhead + kex.server_share_size,
        )


def _discover(package: str) -> Iterable[Algorithm]:
    pkg = importlib.import_module(package)
    for mod in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
        if mod.name.startswith("_"):
            continue
        module = importlib.import_module(f"{package}.{mod.name}")
        algorithm = getattr(module, "ALGORITHM", None)
        if algorithm is None:
            raise RegistryError(f"{package}.{mod.name} defines no ALGORITHM")
        yield algorithm


def build_registry() -> AlgorithmRegistry:
    """Discovers every algorithm file and every suite in vpn.algorithms."""
    registry = AlgorithmRegistry()
    for package in ("vpn.algorithms.authentication", "vpn.algorithms.key_exchange"):
        for algorithm in _discover(package):
            registry.register_algorithm(algorithm)
    from vpn.algorithms.suites import SUITES
    for suite in SUITES:
        registry.register_suite(suite)
    return registry


@lru_cache(maxsize=1)
def default_registry() -> AlgorithmRegistry:
    """The process-wide registry (built once)."""
    return build_registry()
