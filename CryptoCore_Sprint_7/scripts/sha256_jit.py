"""Optional JIT accelerator for the *student-written* FIPS 180-4 SHA-256.

This copies the same round logic from cryptocore.hash.sha256, translated to
Numba's 32-bit integer types. It NEVER calls hashlib for its own digest.
Used only by large-file validation; the portable SHA256 remains the default.
Requires numpy + numba, not included in the application's dependencies.
"""
from cryptocore.hash.sha256 import SHA256, K
import numpy as np
from numba import njit

K_WORDS = np.array(K, dtype=np.uint32)

@njit(cache=True)
def _compress_many(state, data):
    n = len(data)
    w = np.empty(64, dtype=np.uint32)
    for pos in range(0,n,64):
        for i in range(16):
            at=pos+4*i
            w[i] = (np.uint32(data[at]) << np.uint32(24)) | (np.uint32(data[at+1]) << np.uint32(16)) | (np.uint32(data[at+2]) << np.uint32(8)) | np.uint32(data[at+3])
        for i in range(16, 64):
            x=w[i-15]; y=w[i-2]
            s0=((x>>np.uint32(7)) | (x<<np.uint32(25))) ^ ((x>>np.uint32(18)) | (x<<np.uint32(14))) ^ (x>>np.uint32(3))
            s1=((y>>np.uint32(17)) | (y<<np.uint32(15))) ^ ((y>>np.uint32(19)) | (y<<np.uint32(13))) ^ (y>>np.uint32(10))
            w[i] = np.uint32(w[i-16]+s0+w[i-7]+s1)
        a,b,c,d,e,f,g,h=state[0],state[1],state[2],state[3],state[4],state[5],state[6],state[7]
        for i in range(64):
            s1=((e>>np.uint32(6)) | (e<<np.uint32(26))) ^ ((e>>np.uint32(11)) | (e<<np.uint32(21))) ^ ((e>>np.uint32(25)) | (e<<np.uint32(7)))
            ch=(e&f)^((~e)&g)
            t1=np.uint32(h+s1+ch+K_WORDS[i]+w[i])
            s0=((a>>np.uint32(2)) | (a<<np.uint32(30))) ^ ((a>>np.uint32(13)) | (a<<np.uint32(19))) ^ ((a>>np.uint32(22)) | (a<<np.uint32(10)))
            maj=(a&b)^(a&c)^(b&c)
            t2=np.uint32(s0+maj)
            a,b,c,d,e,f,g,h=np.uint32(t1+t2),a,b,c,np.uint32(d+t1),e,f,g
        state[0]=np.uint32(state[0]+a); state[1]=np.uint32(state[1]+b)
        state[2]=np.uint32(state[2]+c); state[3]=np.uint32(state[3]+d)
        state[4]=np.uint32(state[4]+e); state[5]=np.uint32(state[5]+f)
        state[6]=np.uint32(state[6]+g); state[7]=np.uint32(state[7]+h)
    return state

class SHA256JIT(SHA256):
    """Streaming SHA256 using accelerated handwritten rounds (validation only)."""
    def _process_block(self, block):
        self.h = [int(x) for x in _compress_many(np.array(self.h, dtype=np.uint32), np.frombuffer(block, dtype=np.uint8))]

    def update(self, data):
        data=bytes(data)
        self.count += len(data)
        if self.count >= (1 << 61):
            raise ValueError('SHA-256 message too large')
        buf=self.buffer+data
        n=len(buf)//64*64
        if n:
            self.h=[int(x) for x in _compress_many(np.array(self.h, dtype=np.uint32), np.frombuffer(buf[:n], dtype=np.uint8))]
        self.buffer=buf[n:]
        return self
