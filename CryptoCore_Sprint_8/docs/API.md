# CryptoCore — API Reference

**Version:** 1.0.0. **Compatibility:** Python 3.10+, ASCII/hex CLI options, binary `bytes` API. All source modules are importable as `cryptocore.*`.

## `cryptocore.aes`

- `encrypt_block(key: bytes, plaintext: bytes) -> bytes`: AES-128 encryption of exactly 16 bytes; input key and block must each be 16 bytes. Returns a 16-byte ciphertext. Raises `ValueError` for wrong lengths; imports PyCryptodome AES, with `cryptography` fallback.
- `decrypt_block(key: bytes, ciphertext: bytes) -> bytes`: reverse primitive, same validation and output size. Security: individual ECB blocks do not conceal plaintext patterns across multiple blocks.

```python
from cryptocore.aes import encrypt_block, decrypt_block
key = bytes(range(16)); original = bytes(16)
assert decrypt_block(key, encrypt_block(key, original)) == original
```

## `cryptocore.modes.classic`

- `encrypt(data: bytes, mode: str, key: bytes, iv: bytes | None = None) -> bytes`: return AES ciphertext. `mode` is one of `ecb`, `cbc`, `cfb`, `ofb`, `ctr`. Key 16 bytes, IV 16 bytes except ECB (must be None). PKCS#7 in ECB/CBC. Raises `ValueError` for invalid key, IV, mode, or counter overflow.
- `decrypt(data: bytes, mode: str, key: bytes, iv: bytes | None = None) -> bytes`: inverse. Raises `ValueError` for invalid PKCS#7 or truncated CBC/ECB ciphertext. Legacy modes offer **no authentication**.
- `ModeContext(mode: str, key: bytes, iv: bytes | None, decrypt: bool = False)`: incremental engine with `update(data: bytes) -> bytes` and `finalize() -> bytes`. Call `finalize()` exactly once.
- `transform_stream(fin: BinaryIO, fout: BinaryIO, mode: str, key: bytes, iv: bytes | None, decrypt: bool = False, chunk_size: int = 65536) -> None`: write streaming transform to output. File objects must be binary, `chunk_size > 0`.
- `pkcs7_pad(data: bytes) -> bytes`; `pkcs7_unpad(data: bytes) -> bytes`: 16-byte-block padding/unpadding; unpad raises `ValueError` when malformed.

```python
from cryptocore.modes import encrypt, decrypt
key = bytes(range(16)); iv = bytes(range(16, 32))
assert decrypt(encrypt(b'abc', 'cbc', key, iv), 'cbc', key, iv) == b'abc'
```

## `cryptocore.csprng`

- `generate_random_bytes(num_bytes: int) -> bytes`: CSPRNG from `os.urandom()`. Returns exactly the requested count; `ValueError` on negative/noninteger size and `RuntimeError` if OS random fails. Use 16 bytes for keys/legacy IV and 12 bytes for GCM nonce; do not generate nonces with `random`.

## `cryptocore.hash`

- `SHA256(data: bytes = b'')` and `SHA3_256(data: bytes = b'')`: independent SHA-256/FIPS 180-4 and Keccak SHA3-256/FIPS 202 implementations. Both offer `.update(data) -> self`, `.copy()`, `.digest() -> bytes` (32 bytes), `.hexdigest() -> str` (64 lower-case hex characters). SHA-256 raises `ValueError` if message length exceeds 64-bit bit-length field. Memory use is bounded by the current input chunk. `.digest()` is non-destructive.
- `HASHES: dict[str, type]`: map of CLI hash names (`sha256`, `sha3-256`).

```python
from cryptocore.hash import SHA256, SHA3_256
assert SHA256(b'abc').hexdigest() == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
assert len(SHA3_256(b'abc').digest()) == 32
```

## `cryptocore.mac`

- `HMACSHA256(key: bytes, data: bytes = b'', hash_factory=SHA256)`: hand-built HMAC construction. Supports arbitrary key length, streaming `.update(data)`, `.copy()`, `.digest() -> bytes` and `.hexdigest() -> str`. Default digest backend is *our own* `SHA256`. For high iteration counts, inject `hashlib.sha256` as backend while keeping our HMAC construction.
- `hmac_sha256(key: bytes, message: bytes) -> bytes`: convenience function returning 32-byte tag. Does not verify automatically — use `hmac.compare_digest()` for comparisons.

```python
from cryptocore.mac.hmac import hmac_sha256
assert len(hmac_sha256(b'key', b'message')) == 32
```

## `cryptocore.aead.gcm`

- `GCM(key: bytes, nonce: bytes | None = None)`: AES-128-GCM with 12-byte generated nonce unless explicitly set; `.encrypt(plaintext: bytes, aad: bytes = b'') -> bytes` produces `nonce[12] + ciphertext + tag[16]`. `.decrypt(data: bytes, aad: bytes = b'') -> bytes` reads format and authenticates before returning plaintext. Wrong tag/key/AAD raises `AuthenticationError`.
- `gcm_encrypt_raw(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b'') -> tuple[bytes, bytes]`: raw `(ciphertext, 16-byte tag)` for arbitrary nonce length per NIST SP 800-38D. Does not include nonce in return value.
- `gcm_decrypt_raw(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b'') -> bytes`: constant-time tag check before decrypt. Authentication failure raises `AuthenticationError`.
- `GHASH(h: bytes)`: public incremental GHASH state, `.update_aad(data)`, `.update_ciphertext(data)`, `.digest() -> bytes`. `h` must be a 16-byte AES-derived GHASH key. Once ciphertext updates start, AAD cannot be appended (`ValueError`). `digest()` finalizes state; call once.
- `encrypt_stream(fin, fout, key, nonce, aad=b'', chunk_size=65536)` and `decrypt_stream(...)`: file-like binary streams; caller handles 12-byte header. Stream API accepts bytes AAD **or an iterable of AAD chunks**. Decrypt requires a seekable input ending with 16-byte tag; it verifies before writing plaintext to `fout`.

```python
from cryptocore.aead.gcm import gcm_encrypt_raw, gcm_decrypt_raw
key = b'K'*16; nonce = b'N'*12
ct, tag = gcm_encrypt_raw(key, nonce, b'hello', b'context')
assert gcm_decrypt_raw(key, nonce, ct, tag, b'context') == b'hello'
```

**Security:** A fresh nonce is mandatory for each encryption with a given key; never disable authentication. GHASH is Python reference code, not constant-time. Do not reuse this implementation for protecting production secrets.

## `cryptocore.aead.etm`

- `etm_encrypt_raw(master_key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b'') -> tuple[bytes, bytes]`: AES-CTR ciphertext and HMAC-SHA256 tag, with 16-byte master key and IV. Derives `encryption` and `authentication` subkeys using own context hierarchy. Tag over `IV || ciphertext || AAD`.
- `etm_decrypt_raw(master_key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b'') -> bytes`: constant-time HMAC verification before decryption. Wrong key, AAD or content raises `AuthenticationError`.
- `encrypt_stream(fin, fout, master_key, iv, aad=b'', chunk_size=65536)` and `decrypt_stream(...)`: raw ciphertext+tag stream. Caller writes or reads IV header, and input for decrypt must be seekable. AAD may be provided in chunks.

**Security:** The format is course-specific, not standardized. To avoid ambiguity, use a fixed, agreed AAD encoding and key hierarchy on both sides. Prefer standard AES-GCM for external interoperability.

## `cryptocore.kdf`

- `pbkdf2_hmac_sha256(password: bytes | str, salt: bytes, iterations: int, dklen: int, *, pure_python: bool = False) -> bytes`: manual RFC 8018 PBKDF2 loop and manual Sprint 5 HMAC, exact `dklen` bytes. `iterations > 0`, `dklen > 0`, max `(2^32 - 1) * 32`. Invalid types/ranges raise `ValueError`. If `pure_python=True`, also uses Sprint 4 SHA-256; otherwise only the SHA-256 compression is delegated to native hashlib for speed. Avoid treating this as a replacement for a modern password-hashing scheme in a deployed application.
- `derive_key(master_key: bytes, context: str | bytes, length: int = 32) -> bytes`: course-specified deterministic HMAC-based hierarchy, `HMAC(master_key, context || uint32_be(counter))` repeated. `context` nonempty, `length` positive. Returns exactly `length` bytes. Distinct contexts should be used per purpose. **Not HKDF/RFC 5869**, despite a suggested filename in the syllabus.

```python
from cryptocore.kdf import pbkdf2_hmac_sha256, derive_key
root = pbkdf2_hmac_sha256('password', b'salt', 100000, 32)
encryption_key = derive_key(root, 'encryption', 16)
mac_key = derive_key(root, 'authentication', 32)
assert encryption_key != mac_key[:16]
```

## `cryptocore.cli`

- `main(argv: list[str] | None = None) -> int`: parse `cryptocore` AES commands or subcommands `dgst` and `derive`. Returns 0 on success; returns 1 for I/O, verification, parse/crypto value exceptions. `argparse` can raise `SystemExit(2)` for invalid CLI syntax, resulting in a nonzero process code. All key and AAD values are hex, except passwords (text/file/env).

Module dependency sketch:

```mermaid
flowchart TD
  CLI[CLI] --> AES[AES primitive]
  CLI --> C[ECB/CBC/CFB/OFB/CTR]
  CLI --> G[GCM and GHASH]
  CLI --> E[Encrypt-then-MAC]
  CLI --> H[SHA-256 and SHA3-256]
  CLI --> M[HMAC-SHA256]
  CLI --> P[PBKDF2]
  CLI --> R[CSPRNG]
  C --> AES
  G --> AES
  E --> C
  E --> M
  E --> K[Key hierarchy]
  M --> H
  P --> M
  K --> M
```
