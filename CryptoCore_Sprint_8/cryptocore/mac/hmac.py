"""From-scratch HMAC construction (RFC 2104/4231), using own SHA-256."""
from ..hash.sha256 import SHA256


class HMACSHA256:
    """Streaming manual HMAC; SHA256 from Sprint 4 is the default backend."""
    block_size = 64
    digest_size = 32

    def __init__(self, key: bytes, data: bytes = b"", hash_factory=SHA256):
        key = bytes(key)
        if len(key) > 64:
            key = hash_factory(key).digest()
        key = key.ljust(64,b"\x00")
        inner_pad = bytes(x ^ 0x36 for x in key)
        outer_pad = bytes(x ^ 0x5c for x in key)
        self._inner = hash_factory(inner_pad)
        self._outer = hash_factory(outer_pad)
        self.update(data)

    def update(self, data: bytes):
        self._inner.update(data)
        return self

    def copy(self):
        copy = self.__class__.__new__(self.__class__)
        copy._inner = self._inner.copy()
        copy._outer = self._outer.copy()
        return copy

    def digest(self) -> bytes:
        outer = self._outer.copy()
        outer.update(self._inner.digest())
        return outer.digest()

    def hexdigest(self) -> str:
        return self.digest().hex()


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 for a binary key and message."""
    return HMACSHA256(key, message).digest()
