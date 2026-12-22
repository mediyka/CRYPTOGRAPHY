"""CLI benchmarks for PBKDF2 (plus AES block and SHA-256)."""
import sys
from pathlib import Path as _Path
sys.path.insert(0,str(_Path(__file__).resolve().parents[1]))

import argparse
import time
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256
from cryptocore.hash.sha256 import SHA256
from cryptocore.aes import encrypt_block


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--iterations',type=int,nargs='+',default=[10000,100000,1000000])
    a=p.parse_args()
    for n in a.iterations:
        if n<1:p.error('All iteration counts must be positive')
        start=time.perf_counter()
        pbkdf2_hmac_sha256(b'test password',b'0123456789abcdef',n,32)
        print(f'PBKDF2-HMAC-SHA256 {n} iterations: {time.perf_counter()-start:.4f} s')
    payload=b'abcd'*8192
    start=time.perf_counter();SHA256(payload).digest()
    print(f'SHA-256 from scratch {len(payload)} bytes: {time.perf_counter()-start:.4f} s')
    start=time.perf_counter()
    for _ in range(1000):encrypt_block(b'k'*16,b'0'*16)
    print(f'AES-128 primitive 1000 blocks: {time.perf_counter()-start:.4f} s')


if __name__=='__main__':main()
