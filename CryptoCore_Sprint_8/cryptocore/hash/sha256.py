"""From-scratch, incremental SHA-256 per NIST FIPS 180-4."""
from struct import unpack, pack

MASK = 0xffffffff
H0 = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
K = (
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)


def _ror(n: int, r: int) -> int:
    return (n >> r) | ((n << (32-r)) & MASK)


class SHA256:
    """A hashlib-like SHA-256 object with update(), copy(), digest(), hexdigest()."""
    digest_size = 32
    block_size = 64
    name = "sha256"

    def __init__(self, data: bytes = b""):
        self.h = list(H0)
        self.buffer = b""
        self.count = 0
        self.update(data)

    def _process_block(self, block: bytes) -> None:
        w = list(unpack(">16I", block)) + [0]*48
        for i in range(16,64):
            a, b = w[i-15], w[i-2]
            s0 = _ror(a,7) ^ _ror(a,18) ^ (a >> 3)
            s1 = _ror(b,17) ^ _ror(b,19) ^ (b >> 10)
            w[i] = (w[i-16] + s0 + w[i-7] + s1) & MASK
        a,b,c,d,e,f,g,h = self.h
        for i in range(64):
            s1 = _ror(e,6) ^ _ror(e,11) ^ _ror(e,25)
            ch = (e & f) ^ ((~e) & g)
            t1 = (h + s1 + ch + K[i] + w[i]) & MASK
            s0 = _ror(a,2) ^ _ror(a,13) ^ _ror(a,22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & MASK
            a,b,c,d,e,f,g,h = ((t1+t2)&MASK),a,b,c,((d+t1)&MASK),e,f,g
        self.h = [(old+val)&MASK for old,val in zip(self.h,(a,b,c,d,e,f,g,h))]

    def update(self, data: bytes):
        data = bytes(data)
        self.count += len(data)
        if self.count >= (1 << 61):
            raise ValueError("SHA-256 message too large for 64-bit bit-length")
        buf = self.buffer + data
        n = len(buf) // 64 * 64
        for i in range(0,n,64):
            self._process_block(buf[i:i+64])
        self.buffer = buf[n:]
        return self

    def copy(self):
        other = self.__class__()
        other.h, other.buffer, other.count = self.h.copy(), self.buffer, self.count
        return other

    def digest(self) -> bytes:
        other = self.copy()
        tail = other.buffer + b"\x80"
        tail += b"\x00"*((56-len(tail))%64)
        tail += pack(">Q",self.count*8)
        for i in range(0,len(tail),64):
            other._process_block(tail[i:i+64])
        return pack(">8I",*other.h)

    def hexdigest(self) -> str:
        return self.digest().hex()
