"""AES-128 block primitives backed by a vetted cryptographic library.

The AES primitive is intentionally *not* reimplemented, as required by Sprint 1.
PyCryptodome is the primary backend. A vetted 'cryptography' backend serves as a
compatibility fallback when PyCryptodome isn't installed.
"""

BLOCK_SIZE = 16


def _check(key: bytes, block: bytes) -> None:
    if len(key) != BLOCK_SIZE or len(block) != BLOCK_SIZE:
        raise ValueError("AES-128 requires a 16-byte key and a 16-byte block")


def encrypt_block(key: bytes, plaintext: bytes) -> bytes:
    """Encrypt exactly one 16-byte block using AES-128."""
    _check(key, plaintext)
    try:
        from Crypto.Cipher import AES
    except ImportError:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        ctx = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return ctx.update(plaintext) + ctx.finalize()
    return AES.new(key, AES.MODE_ECB).encrypt(plaintext)


def decrypt_block(key: bytes, ciphertext: bytes) -> bytes:
    """Decrypt exactly one 16-byte block using AES-128."""
    _check(key, ciphertext)
    try:
        from Crypto.Cipher import AES
    except ImportError:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        ctx = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return ctx.update(ciphertext) + ctx.finalize()
    return AES.new(key, AES.MODE_ECB).decrypt(ciphertext)
