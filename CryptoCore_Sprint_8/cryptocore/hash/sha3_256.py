"""Pure Python Keccak-f[1600] sponge for SHA3-256 (NIST FIPS 202)."""

MASK64 = (1 << 64) - 1
RATE = 136  # SHA3-256: (1600 - 2*256) / 8 bytes
RO = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
RC = (
    0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,
    0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,
    0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,
    0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
    0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,
    0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008,
)


def _rot(x: int, n: int) -> int:
    return ((x << n) | (x >> (64-n))) & MASK64 if n else x


def keccak_f(state: list[int]) -> None:
    """Apply 24 Keccak-f[1600] rounds in place to 25 little-endian lanes."""
    for round_constant in RC:
        c = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20]
             for x in range(5)]
        d = [c[(x-1)%5] ^ _rot(c[(x+1)%5],1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x+5*y] ^= d[x]
        b = [0]*25
        for x in range(5):
            for y in range(5):
                b[y+5*((2*x+3*y)%5)] = _rot(state[x+5*y], RO[x][y])
        for x in range(5):
            for y in range(5):
                state[x+5*y] = (b[x+5*y] ^ ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y])) & MASK64
        state[0] ^= round_constant


class SHA3_256:
    """SHA3-256 hash object with a streaming, from-scratch Keccak sponge."""
    digest_size = 32
    block_size = RATE
    name = "sha3-256"

    def __init__(self, data: bytes = b""):
        self.state = [0]*25
        self.buffer = b""
        self.update(data)

    def _absorb(self, block: bytes) -> None:
        for j in range(RATE//8):
            self.state[j] ^= int.from_bytes(block[j*8:j*8+8],"little")
        keccak_f(self.state)

    def update(self, data: bytes):
        buf = self.buffer + bytes(data)
        n = len(buf) // RATE * RATE
        for i in range(0,n,RATE):
            self._absorb(buf[i:i+RATE])
        self.buffer = buf[n:]
        return self

    def copy(self):
        copy = self.__class__()
        copy.state = self.state.copy()
        copy.buffer = self.buffer
        return copy

    def digest(self) -> bytes:
        copy = self.copy()
        pad = bytearray(copy.buffer + b"\x00"*(RATE-len(copy.buffer)))
        pad[len(copy.buffer)] ^= 0x06  # FIPS 202 SHA3 domain separation
        pad[-1] ^= 0x80               # pad10*1 multi-rate terminator
        copy._absorb(bytes(pad))
        return b"".join(lane.to_bytes(8,"little") for lane in copy.state)[:32]

    def hexdigest(self) -> str:
        return self.digest().hex()
