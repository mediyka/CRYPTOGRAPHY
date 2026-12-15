"""Optional >1GiB SHA-256 streaming test; intentionally NOT run by default."""
import sys
from pathlib import Path as _Path
sys.path.insert(0,str(_Path(__file__).resolve().parents[1]))

import argparse
import hashlib
from pathlib import Path
from cryptocore.csprng import generate_random_bytes
from cryptocore.hash.sha256 import SHA256


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--size-mb',type=int,default=1025,help='MiB; default 1025 > 1GiB')
    p.add_argument('--output',default='big_test.bin')
    p.add_argument('--delete',action='store_true',help='Delete generated file afterwards')
    a=p.parse_args()
    if a.size_mb<1:p.error('Size must be >= 1 MiB')
    target=Path(a.output)
    n=a.size_mb*1024*1024
    print('Generating',n,'bytes; this may take a long time and use disk space...',flush=True)
    with target.open('wb') as f:
        for _ in range(a.size_mb):f.write(generate_random_bytes(1024*1024))
    ours=SHA256();reference=hashlib.sha256()
    with target.open('rb') as f:
        while block:=f.read(64*1024):
            ours.update(block);reference.update(block)
    matching=ours.digest()==reference.digest()
    print('SHA-256 match with hashlib:',matching)
    if a.delete:target.unlink()
    if not matching: raise SystemExit(1)


if __name__=='__main__':main()
