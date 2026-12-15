"""Generate CSPRNG output file for an EXTERNAL NIST STS test run."""
import sys
from pathlib import Path as _Path
sys.path.insert(0,str(_Path(__file__).resolve().parents[1]))

import argparse
from pathlib import Path
from cryptocore.csprng import generate_random_bytes


def main():
    p=argparse.ArgumentParser(description='Create raw random input for official NIST STS')
    p.add_argument('--size',type=int,default=10_000_000,help='Size in bytes (default 10 MB)')
    p.add_argument('--output',default='nist_test_data.bin')
    a=p.parse_args()
    if a.size <= 0: p.error('Size must be positive')
    dest=Path(a.output)
    with dest.open('wb') as fout:
        left=a.size
        while left:
            count=min(left,1_048_576)
            fout.write(generate_random_bytes(count))
            left-=count
    print(f'Generated {a.size} random bytes in {dest}. Run external NIST STS manually.')
    print('This script does NOT execute or certify any of the 15 NIST STS tests.')


if __name__=='__main__':main()
