"""Hashing implementations created from scratch in Sprint 4."""
from .sha256 import SHA256
from .sha3_256 import SHA3_256

HASHES = {"sha256": SHA256, "sha3-256": SHA3_256}
