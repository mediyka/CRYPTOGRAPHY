"""Educational Encrypt-then-MAC: AES-CTR + HMAC-SHA256 with separate subkeys."""
from hmac import compare_digest
from io import BytesIO
from ..modes.classic import ModeContext, transform_stream
from ..mac.hmac import HMACSHA256
def derive_key(master_key: bytes, context: str | bytes, length: int) -> bytes:
    """Sprint 6 ETM key separation, moved to kdf.hierarchy in Sprint 7."""
    if isinstance(context,str): context=context.encode("utf-8")
    if not master_key or not context or length < 1:
        raise ValueError("Master key, context and length must be valid")
    return b"".join(HMACSHA256(master_key, context + i.to_bytes(4,"big")).digest()
                    for i in range(1, (length+31)//32+1))[:length]

from .gcm import AuthenticationError, _aad_chunks


def _separated_keys(master_key: bytes) -> tuple[bytes,bytes]:
    if len(master_key) != 16:
        raise ValueError("Encrypt-then-MAC expects a 16-byte master key")
    return (derive_key(master_key, "encryption",16),
            derive_key(master_key, "authentication",32))


def etm_encrypt_raw(master_key: bytes, iv: bytes,
                    plaintext: bytes, aad: bytes = b"") -> tuple[bytes,bytes]:
    """Returns ciphertext and 32-byte HMAC(IV || ciphertext || AAD)."""
    if len(iv) != 16:
        raise ValueError("CTR IV must be exactly 16 bytes")
    ek,mk = _separated_keys(master_key)
    from ..modes.classic import encrypt
    ciphertext = encrypt(plaintext,"ctr",ek,iv)
    tag = HMACSHA256(mk,iv+ciphertext+aad).digest()
    return ciphertext,tag


def etm_decrypt_raw(master_key: bytes,iv: bytes,
                    ciphertext: bytes,tag: bytes,aad: bytes = b"") -> bytes:
    """Verify MAC before processing ciphertext."""
    if len(tag) != 32:
        raise AuthenticationError("Authentication failed: invalid Encrypt-then-MAC tag size")
    ek,mk = _separated_keys(master_key)
    expected = HMACSHA256(mk,iv+ciphertext+aad).digest()
    if not compare_digest(tag,expected):
        raise AuthenticationError("Authentication failed: wrong key, AAD or ciphertext")
    from ..modes.classic import decrypt
    return decrypt(ciphertext,"ctr",ek,iv)


def encrypt_stream(fin,fout,master_key: bytes,iv: bytes,
                   aad: bytes = b"",chunk_size: int = 65536) -> None:
    """Write ciphertext and 32-byte HMAC, while caller writes the IV prefix."""
    ek,mk = _separated_keys(master_key)
    mac = HMACSHA256(mk,iv)
    ctr = ModeContext("ctr",ek,iv)
    while True:
        chunk = fin.read(chunk_size)
        if not chunk: break
        ciphertext = ctr.update(chunk)
        fout.write(ciphertext)
        mac.update(ciphertext)
    tail = ctr.finalize()
    fout.write(tail)
    mac.update(tail)
    for aad_chunk in _aad_chunks(aad):
        mac.update(aad_chunk)
    fout.write(mac.digest())


def decrypt_stream(fin,fout,master_key: bytes,iv: bytes,
                   aad: bytes = b"",chunk_size: int = 65536) -> None:
    """Authenticate full ciphertext in first pass; emit plaintext in second pass."""
    ek,mk = _separated_keys(master_key)
    start = fin.tell()
    fin.seek(0,2)
    length = fin.tell()-start-32
    if length < 0:
        raise AuthenticationError("Encrypt-then-MAC input is shorter than its tag")
    fin.seek(start)
    mac = HMACSHA256(mk,iv)
    remaining = length
    while remaining:
        chunk = fin.read(min(chunk_size,remaining))
        if not chunk: raise OSError("Input truncated during MAC verification")
        mac.update(chunk)
        remaining -= len(chunk)
    tag = fin.read(32)
    for aad_chunk in _aad_chunks(aad):
        mac.update(aad_chunk)
    if not compare_digest(tag,mac.digest()):
        raise AuthenticationError("Authentication failed: wrong key, AAD or ciphertext")
    fin.seek(start)
    ctr = ModeContext("ctr",ek,iv,decrypt=True)
    remaining = length
    while remaining:
        chunk = fin.read(min(chunk_size,remaining))
        if not chunk: raise OSError("Input changed during authenticated decryption")
        fout.write(ctr.update(chunk))
        remaining -= len(chunk)
    fout.write(ctr.finalize())
