"""Verify JIT rounds against both portable student's SHA256 and hashlib."""
import hashlib
import os
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cryptocore.hash.sha256 import SHA256
from sha256_jit import SHA256JIT

LENGTHS=[0,1,3,7,55,56,63,64,65,123,128,255,256,257,1024,4096,65535,65536,1_000_123]
for i,n in enumerate(LENGTHS,1):
    data=os.urandom(n)
    chunks=[data[:min(n,3)],data[min(n,3):min(n,80)],data[min(n,80):]]
    plain=SHA256();accelerated=SHA256JIT();ref=hashlib.sha256()
    for chunk in chunks:
        plain.update(chunk);accelerated.update(chunk);ref.update(chunk)
    assert plain.digest()==accelerated.digest()==ref.digest(), f'mismatch n={n}'
    print(f'PASS {i:02} length={n} bytes, chunked SHA256 and SHA256JIT and hashlib identical')
print(f'ALL {len(LENGTHS)} EDGE CASES PASS')
