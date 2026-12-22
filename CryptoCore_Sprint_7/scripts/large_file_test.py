"""End-to-end >1GiB file SHA-256 verification against hashlib.

Default --backend python uses the unaccelerated student SHA256 from Sprint 4.
Optional --backend jit runs the same SHA-256 compression rounds from student
code compiled with Numba (requires ``pip install numpy numba``). It is NOT
hashlib and is independently compared with hashlib on the entire large file.
"""
import argparse
import datetime
import hashlib
import os
import platform
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptocore.csprng import generate_random_bytes
from cryptocore.hash.sha256 import SHA256


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--size-mb', type=int, default=1025, help='Size in MiB; 1025 MiB is > 1 GiB')
    p.add_argument('--output', default='big_test.bin')
    p.add_argument('--delete', action='store_true', help='Delete generated file after checking')
    p.add_argument('--backend', choices=['python','jit'], default='python', help='SHA-256 handwritten core implementation to test')
    a = p.parse_args()
    if a.size_mb < 1:
        p.error('Size must be at least one MiB')
    if a.backend == 'jit':
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        try:
            from sha256_jit import SHA256JIT
        except ImportError as exc:
            p.error(f'JIT backend requires pip install numpy numba: {exc}')
        impl = SHA256JIT
    else:
        impl = SHA256
    target = Path(a.output)
    count = a.size_mb * (1024 * 1024)
    print('Date UTC:', datetime.datetime.now(datetime.timezone.utc).isoformat(), flush=True)
    print('Python:', platform.python_version(), 'OS:', platform.platform(), flush=True)
    print('Student implementation:', impl.__name__, 'backend:', a.backend, flush=True)
    print('Target:', str(target), 'bytes:', count, 'GiB:', f'{count/(1024**3):.6f}', flush=True)
    gen_start=time.monotonic()
    with target.open('wb') as f:
        for i in range(a.size_mb):
            f.write(generate_random_bytes(1024 * 1024))
            if (i+1) % 256 == 0:
                print(f'Generated: {i+1} MiB', flush=True)
    print('Generated file size:', target.stat().st_size, 'seconds:', f'{time.monotonic()-gen_start:.3f}', flush=True)
    assert target.stat().st_size == count
    student = impl()
    reference = hashlib.sha256()
    started=time.monotonic()
    total=0
    with target.open('rb') as f:
        while block := f.read(1024*1024):
            student.update(block)
            reference.update(block)
            total += len(block)
            if total % (256*1024*1024) == 0:
                print(f'Hashed: {total//1048576} MiB', flush=True)
    elapsed=time.monotonic()-started
    custom=student.hexdigest();ref=reference.hexdigest()
    print('Bytes read:', total, flush=True)
    print('Elapsed hashing seconds:', f'{elapsed:.3f}', flush=True)
    print('Student SHA-256:', custom, flush=True)
    print('Reference hashlib:', ref, flush=True)
    match=total==count and custom==ref
    print('SHA-256 match with hashlib:', match, flush=True)
    if a.delete:
        target.unlink()
        print('Temporary test file removed:', not target.exists(), flush=True)
    if not match:
        raise SystemExit(1)
    print('TEST PASSED',flush=True)


if __name__ == '__main__':
    main()
