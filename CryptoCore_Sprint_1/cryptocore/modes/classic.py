"""Sprint 1: independent ECB mode with student-written PKCS#7 padding."""
from io import BytesIO
from ..aes import BLOCK_SIZE, encrypt_block, decrypt_block
MODES = ("ecb",)

def pkcs7_pad(data: bytes) -> bytes:
    n = BLOCK_SIZE - len(data)%BLOCK_SIZE
    return data + bytes([n])*n

def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data)%BLOCK_SIZE:
        raise ValueError("Invalid PKCS#7 padded data length")
    n = data[-1]
    if not 1<=n<=BLOCK_SIZE or data[-n:] != bytes([n])*n:
        raise ValueError("Invalid PKCS#7 padding or incorrect key")
    return data[:-n]

class ModeContext:
    """ECB encryption/decryption in streaming blocks with PKCS#7."""
    def __init__(self, mode: str,key: bytes,iv: bytes|None,decrypt: bool=False):
        if mode!='ecb': raise ValueError("Only ECB is supported in Sprint 1")
        if len(key)!=BLOCK_SIZE: raise ValueError("AES-128 requires a 16-byte key")
        if iv is not None: raise ValueError("ECB does not have IV")
        self.key=key;self.decrypt=decrypt;self.buffer=b''
    def _block(self,block):
        return decrypt_block(self.key,block) if self.decrypt else encrypt_block(self.key,block)
    def update(self,data: bytes)->bytes:
        self.buffer+=data
        full=len(self.buffer)//BLOCK_SIZE
        if self.decrypt: full=max(0,full-1)
        n=full*BLOCK_SIZE
        data,self.buffer=self.buffer[:n],self.buffer[n:]
        return b''.join(self._block(data[i:i+BLOCK_SIZE]) for i in range(0,len(data),BLOCK_SIZE))
    def finalize(self)->bytes:
        rest,self.buffer=self.buffer,b''
        if self.decrypt:
            if len(rest)!=BLOCK_SIZE: raise ValueError("ECB ciphertext must contain one or more full blocks")
            return pkcs7_unpad(self._block(rest))
        padded=pkcs7_pad(rest)
        return b''.join(self._block(padded[i:i+BLOCK_SIZE]) for i in range(0,len(padded),BLOCK_SIZE))

def transform_stream(fin,fout,mode: str,key: bytes,iv: bytes|None,
                     decrypt: bool=False,chunk_size: int=65536)->None:
    context=ModeContext(mode,key,iv,decrypt)
    while True:
        block=fin.read(chunk_size)
        if not block: break
        fout.write(context.update(block))
    fout.write(context.finalize())

def encrypt(data:bytes,mode:str,key:bytes,iv:bytes|None=None)->bytes:
    fout=BytesIO(); transform_stream(BytesIO(data),fout,mode,key,iv);return fout.getvalue()

def decrypt(data:bytes,mode:str,key:bytes,iv:bytes|None=None)->bytes:
    fout=BytesIO();transform_stream(BytesIO(data),fout,mode,key,iv,True);return fout.getvalue()
