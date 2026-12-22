"""AES-128-GCM from scratch (GHASH GF(2^128), CTR, nonce derivation).

Only the AES-128 block primitive uses a vetted external library. The GHASH
polynomial is x^128+x^7+x^2+x+1, represented with reduction 0xe1 << 120.
"""
from hmac import compare_digest
from io import BytesIO
from ..aes import encrypt_block
from ..csprng import generate_random_bytes

MASK = (1 << 128)-1
REDUCTION = 0xe1000000000000000000000000000000
MAX_GCM_BLOCKS = (1 << 32)-2


class AuthenticationError(ValueError):
    """An authenticated-decryption failure: no plaintext may be released."""


def _shift(x: int) -> int:
    return (x >> 1) ^ (REDUCTION if x & 1 else 0)


class _Multiplier:
    """Precompute 32 * 16 nibble table entries for fast GHASH multiplication."""
    def __init__(self, h: bytes):
        if len(h) != 16:
            raise ValueError("GHASH subkey must contain 16 bytes")
        v = int.from_bytes(h,"big")
        powers = []
        for _ in range(128):
            powers.append(v)
            v = _shift(v)
        self.table = []
        for pos in range(32):
            p = powers[4*pos:4*pos+4]
            self.table.append([((p[0] if n & 8 else 0) ^
                                (p[1] if n & 4 else 0) ^
                                (p[2] if n & 2 else 0) ^
                                (p[3] if n & 1 else 0))
                               for n in range(16)])

    def multiply(self, x: int) -> int:
        out = 0
        for i in range(32):
            out ^= self.table[i][(x >> (124-4*i)) & 15]
        return out


class GHASH:
    """Incremental GHASH over AAD and ciphertext, including length encoding."""
    def __init__(self, h: bytes):
        self.mul = _Multiplier(h)
        self.value = 0
        self.buffer = b""
        self.aad_length = 0
        self.cipher_length = 0
        self._cipher_started = False

    def _update(self, data: bytes) -> None:
        buf = self.buffer + bytes(data)
        n = len(buf) // 16 * 16
        for i in range(0,n,16):
            self.value = self.mul.multiply(self.value ^ int.from_bytes(buf[i:i+16],"big"))
        self.buffer = buf[n:]

    def _flush(self) -> None:
        if self.buffer:
            self.value = self.mul.multiply(self.value ^ int.from_bytes(self.buffer.ljust(16,b"\x00"),"big"))
            self.buffer = b""

    def update_aad(self, data: bytes) -> None:
        if self._cipher_started:
            raise ValueError("Cannot append AAD after ciphertext")
        self.aad_length += len(data)
        if self.aad_length >= (1 << 61):
            raise ValueError("AAD too long")
        self._update(data)

    def update_ciphertext(self, data: bytes) -> None:
        if not self._cipher_started:
            self._flush()
            self._cipher_started = True
        self.cipher_length += len(data)
        if self.cipher_length >= (1 << 61):
            raise ValueError("Ciphertext too long")
        self._update(data)

    def digest(self) -> bytes:
        self._flush()
        lengths = (self.aad_length * 8).to_bytes(8,"big") + (self.cipher_length * 8).to_bytes(8,"big")
        self.value = self.mul.multiply(self.value ^ int.from_bytes(lengths,"big"))
        return self.value.to_bytes(16,"big")


def _j0(key: bytes, nonce: bytes) -> bytes:
    if len(nonce) == 12:
        return nonce + b"\x00\x00\x00\x01"
    gh = GHASH(encrypt_block(key,b"\x00"*16))
    gh.update_ciphertext(nonce)
    return gh.digest()


class _GcmCtr:
    def __init__(self,key: bytes,j0: bytes):
        self.key = key
        self.prefix = j0[:12]
        self.counter = int.from_bytes(j0[12:],"big")
        self.blocks = 0
        self.keystream = b""

    def update(self, data: bytes) -> bytes:
        data = bytes(data)
        out = bytearray()
        offset = 0
        while offset < len(data):
            if not self.keystream:
                if self.blocks >= MAX_GCM_BLOCKS:
                    raise ValueError("GCM block limit reached")
                self.counter = (self.counter+1) & 0xffffffff
                self.keystream = encrypt_block(self.key, self.prefix+self.counter.to_bytes(4,"big"))
                self.blocks += 1
            n = min(len(data)-offset,len(self.keystream))
            out.extend(a ^ b for a,b in zip(data[offset:offset+n], self.keystream[:n]))
            self.keystream = self.keystream[n:]
            offset += n
        return bytes(out)


def gcm_encrypt_raw(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes,bytes]:
    """Encrypt and return (ciphertext, 16-byte tag); nonce isn't in this tuple."""
    j0 = _j0(key,nonce)
    cipher = _GcmCtr(key,j0).update(plaintext)
    gh = GHASH(encrypt_block(key,b"\x00"*16))
    gh.update_aad(aad)
    gh.update_ciphertext(cipher)
    tag = bytes(a ^ b for a,b in zip(encrypt_block(key,j0),gh.digest()))
    return cipher,tag


def gcm_decrypt_raw(key: bytes, nonce: bytes, ciphertext: bytes,
                    tag: bytes, aad: bytes = b"") -> bytes:
    """Verify tag in constant time *before* decrypting/releasing plaintext."""
    if len(tag) != 16:
        raise AuthenticationError("Authentication failed: tag length is not 16 bytes")
    j0 = _j0(key,nonce)
    gh = GHASH(encrypt_block(key,b"\x00"*16))
    gh.update_aad(aad)
    gh.update_ciphertext(ciphertext)
    expected = bytes(a^b for a,b in zip(encrypt_block(key,j0),gh.digest()))
    if not compare_digest(tag,expected):
        raise AuthenticationError("Authentication failed: invalid key, AAD or ciphertext")
    return _GcmCtr(key,j0).update(ciphertext)


class GCM:
    """High-level wrapper using wire format: nonce(12) || ciphertext || tag(16)."""
    def __init__(self,key: bytes,nonce: bytes | None = None):
        if len(key) != 16:
            raise ValueError("AES-128 key must contain exactly 16 bytes")
        self.key = key
        self.nonce = generate_random_bytes(12) if nonce is None else nonce

    def encrypt(self,plaintext: bytes,aad: bytes = b"") -> bytes:
        if len(self.nonce) != 12:
            raise ValueError("High-level GCM file format requires a 12-byte nonce")
        ciphertext,tag = gcm_encrypt_raw(self.key,self.nonce,plaintext,aad)
        return self.nonce + ciphertext + tag

    def decrypt(self,data: bytes,aad: bytes = b"") -> bytes:
        if len(data) < 28:
            raise AuthenticationError("GCM input must contain nonce and tag")
        return gcm_decrypt_raw(self.key,data[:12],data[12:-16],data[-16:],aad)


def _aad_chunks(aad):
    """Accept binary AAD or an iterable of chunks for arbitrarily large AAD."""
    if isinstance(aad,(bytes,bytearray,memoryview)):
        yield bytes(aad)
    else:
        yield from aad


def encrypt_stream(fin, fout, key: bytes, nonce: bytes,
                   aad: bytes = b"", chunk_size: int = 65536) -> None:
    """Write ciphertext and tag only (caller writes nonce header)."""
    j0 = _j0(key,nonce)
    ctr = _GcmCtr(key,j0)
    gh = GHASH(encrypt_block(key,b"\x00"*16))
    for aad_chunk in _aad_chunks(aad):
        gh.update_aad(aad_chunk)
    while True:
        block = fin.read(chunk_size)
        if not block: break
        ciphertext = ctr.update(block)
        fout.write(ciphertext)
        gh.update_ciphertext(ciphertext)
    fout.write(bytes(x ^ y for x,y in zip(encrypt_block(key,j0),gh.digest())))


def decrypt_stream(fin, fout, key: bytes, nonce: bytes,
                   aad: bytes = b"", chunk_size: int = 65536) -> None:
    """Seekable encrypted input. Authenticate in first pass, decrypt in second.

    The caller must pass the stream positioned at the first ciphertext byte;
    it must end with the 16-byte authentication tag.
    """
    start = fin.tell()
    fin.seek(0,2)
    end = fin.tell()
    cipher_length = end - start - 16
    if cipher_length < 0:
        raise AuthenticationError("GCM ciphertext is shorter than its tag")
    fin.seek(start)
    j0 = _j0(key,nonce)
    gh = GHASH(encrypt_block(key,b"\x00"*16))
    for aad_chunk in _aad_chunks(aad):
        gh.update_aad(aad_chunk)
    remaining = cipher_length
    while remaining:
        chunk = fin.read(min(chunk_size,remaining))
        if not chunk: raise OSError("Input truncated during GCM authentication")
        gh.update_ciphertext(chunk)
        remaining -= len(chunk)
    tag = fin.read(16)
    if len(tag) != 16:
        raise AuthenticationError("GCM authentication tag is truncated")
    expected = bytes(a ^ b for a,b in zip(encrypt_block(key,j0),gh.digest()))
    if not compare_digest(tag,expected):
        raise AuthenticationError("Authentication failed: invalid key, AAD or ciphertext")
    # Only after authentication succeeds do we write plaintext.
    fin.seek(start)
    ctr = _GcmCtr(key,j0)
    remaining = cipher_length
    while remaining:
        chunk = fin.read(min(chunk_size,remaining))
        if not chunk: raise OSError("Input changed during GCM decryption")
        fout.write(ctr.update(chunk))
        remaining -= len(chunk)
