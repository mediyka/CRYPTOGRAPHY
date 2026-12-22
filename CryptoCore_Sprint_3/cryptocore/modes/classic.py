"""Student-written ECB, CBC, CFB-128, OFB and CTR mode logic over AES blocks."""
from io import BytesIO
from ..aes import BLOCK_SIZE, encrypt_block, decrypt_block

MODES = ("ecb", "cbc", "cfb", "ofb", "ctr")
MASK_128 = (1 << 128) - 1


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("XOR operands must have equal length")
    return bytes(a ^ b for a, b in zip(left, right))


def pkcs7_pad(data: bytes) -> bytes:
    pad = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad]) * pad


def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("Invalid PKCS#7 padded data length")
    n = data[-1]
    if not 1 <= n <= BLOCK_SIZE or data[-n:] != bytes([n]) * n:
        raise ValueError("Invalid PKCS#7 padding or incorrect key")
    return data[:-n]


class ModeContext:
    """Incremental mode engine: update(bytes)->bytes and finalize()->bytes.

    PKCS#7 applies to ECB/CBC only. Stream modes don't change plaintext length.
    No attempt is made to authenticate legacy unauthenticated modes.
    """

    def __init__(self, mode: str, key: bytes, iv: bytes | None, decrypt: bool = False):
        if mode not in MODES:
            raise ValueError(f"Unsupported mode: {mode}")
        if len(key) != BLOCK_SIZE:
            raise ValueError("AES-128 key must contain exactly 16 bytes")
        if mode == "ecb":
            if iv is not None:
                raise ValueError("ECB does not use an IV")
        elif iv is None or len(iv) != BLOCK_SIZE:
            raise ValueError("CBC/CFB/OFB/CTR require exactly 16 IV bytes")
        self.mode, self.key, self.decrypt = mode, key, decrypt
        self.buffer = b""
        self.state = iv
        self.counter = int.from_bytes(iv, "big") if mode == "ctr" else None
        self.exhausted = False

    def _block(self, block: bytes) -> bytes:
        if self.mode == "ecb":
            return decrypt_block(self.key, block) if self.decrypt else encrypt_block(self.key, block)
        if self.mode == "cbc":
            if self.decrypt:
                out = xor_bytes(decrypt_block(self.key, block), self.state)
                self.state = block
            else:
                out = encrypt_block(self.key, xor_bytes(block, self.state))
                self.state = out
            return out
        if self.mode == "cfb":
            out = xor_bytes(block, encrypt_block(self.key, self.state))
            self.state = block if self.decrypt else out
            return out
        if self.mode == "ofb":
            self.state = encrypt_block(self.key, self.state)
            return xor_bytes(block, self.state)
        if self.exhausted:
            raise ValueError("CTR counter exhausted: refusing counter reuse")
        key_stream = encrypt_block(self.key, self.counter.to_bytes(16, "big"))
        self.counter += 1
        if self.counter > MASK_128:
            self.exhausted = True
        return xor_bytes(block, key_stream)

    def update(self, data: bytes) -> bytes:
        self.buffer += data
        # CBC/ECB decryption delays one whole block until final padding validation.
        full = len(self.buffer) // BLOCK_SIZE
        if self.decrypt and self.mode in ("ecb", "cbc"):
            full = max(0, full - 1)
        consumed = full * BLOCK_SIZE
        work, self.buffer = self.buffer[:consumed], self.buffer[consumed:]
        return b"".join(self._block(work[i:i+BLOCK_SIZE])
                        for i in range(0, len(work), BLOCK_SIZE))

    def finalize(self) -> bytes:
        rest, self.buffer = self.buffer, b""
        if self.mode in ("ecb", "cbc"):
            if not self.decrypt:
                return b"".join(self._block(pkcs7_pad(rest)[i:i+BLOCK_SIZE])
                                for i in range(0, len(pkcs7_pad(rest)), BLOCK_SIZE))
            if len(rest) != BLOCK_SIZE:
                raise ValueError("CBC/ECB ciphertext must contain one or more full blocks")
            return pkcs7_unpad(self._block(rest))
        if not rest:
            return b""
        # For a partial final stream block, advance the state once, and truncate keystream.
        if self.mode == "cfb":
            return xor_bytes(rest, encrypt_block(self.key, self.state)[:len(rest)])
        if self.mode == "ofb":
            return xor_bytes(rest, encrypt_block(self.key, self.state)[:len(rest)])
        if self.exhausted:
            raise ValueError("CTR counter exhausted: refusing counter reuse")
        return xor_bytes(rest, encrypt_block(self.key, self.counter.to_bytes(16, "big"))[:len(rest)])


def transform_stream(fin, fout, mode: str, key: bytes, iv: bytes | None,
                     decrypt: bool = False, chunk_size: int = 65536) -> None:
    """Process a binary file stream with bounded memory (except a single chunk)."""
    context = ModeContext(mode, key, iv, decrypt)
    while True:
        data = fin.read(chunk_size)
        if not data:
            break
        fout.write(context.update(data))
    fout.write(context.finalize())


def encrypt(data: bytes, mode: str, key: bytes, iv: bytes | None = None) -> bytes:
    output = BytesIO()
    transform_stream(BytesIO(data), output, mode, key, iv)
    return output.getvalue()


def decrypt(data: bytes, mode: str, key: bytes, iv: bytes | None = None) -> bytes:
    output = BytesIO()
    transform_stream(BytesIO(data), output, mode, key, iv, decrypt=True)
    return output.getvalue()
