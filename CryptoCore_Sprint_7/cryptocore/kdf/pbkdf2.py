"""Manual PBKDF2-HMAC-SHA256 key stretching following RFC 2898/8018.

The PBKDF2 and HMAC constructions remain student-written; high iteration
counts use the SHA-256 primitive in Python's native hashlib by default for
speed. Set pure_python=True to use our Sprint 4 SHA-256 implementation at
all levels. hashlib.pbkdf2_hmac() is NOT called anywhere.
"""
import hashlib
from ..hash.sha256 import SHA256
from ..mac.hmac import HMACSHA256


def pbkdf2_hmac_sha256(password: bytes | str, salt: bytes, iterations: int,
                       dklen: int, *, pure_python: bool = False) -> bytes:
    """PBKDF2-HMAC-SHA256(password, salt, c, dklen); output exactly dklen bytes."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not isinstance(password,(bytes,bytearray)) or not isinstance(salt,(bytes,bytearray)):
        raise ValueError("Password and salt must be byte strings")
    if isinstance(iterations,bool) or not isinstance(iterations,int) or iterations < 1:
        raise ValueError("Iterations must be a positive integer")
    if isinstance(dklen,bool) or not isinstance(dklen,int) or dklen < 1 or dklen > (2**32-1)*32:
        raise ValueError("Invalid derived key length")
    # HMAC construction is our own; only the hash compression backend changes.
    hash_factory = SHA256 if pure_python else hashlib.sha256
    base_hmac = HMACSHA256(password,hash_factory=hash_factory)
    derived = bytearray()
    for block_i in range(1, (dklen + 31)//32 + 1):
        u = base_hmac.copy().update(bytes(salt) + block_i.to_bytes(4,"big")).digest()
        accumulator = bytearray(u)
        for _ in range(1, iterations):
            u = base_hmac.copy().update(u).digest()
            for i, val in enumerate(u):
                accumulator[i] ^= val
        derived.extend(accumulator)
    return bytes(derived[:dklen])
