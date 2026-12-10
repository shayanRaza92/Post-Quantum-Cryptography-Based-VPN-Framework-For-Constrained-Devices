"""Cryptographic algorithms, one file per algorithm.

authentication/  signature algorithms (common interface: vpn.core.registry.SignatureAlgorithm)
key_exchange/    key exchange algorithms (common interface: vpn.core.registry.KeyExchangeAlgorithm)
suites.py        the two VPN modes (suite ID on the wire)
native/          the ML-KEM-512 C library, loaded through ctypes
"""
