"""Sprint 4 reproducible benchmarks (streaming own SHA-256 and SHA3-256 vs hashlib)."""
import sys,time,hashlib,os,platform,datetime,argparse
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256

def test(name,factory,payload,part=65536):
    t=time.perf_counter(); obj=factory()
    for i in range(0,len(payload),part): obj.update(payload[i:i+part])
    digest=obj.digest();elapsed=time.perf_counter()-t
    return digest,elapsed

def main():
    p=argparse.ArgumentParser();p.add_argument('--size-mib',type=int,default=2);args=p.parse_args()
    if args.size_mib<1: p.error('Positive size required')
    data=b'CryptoCore benchmark 2026\0' * ((args.size_mib*1024*1024)//26+1)
    data=data[:args.size_mib*1024*1024]
    print('Date:',datetime.datetime.now(datetime.timezone.utc).isoformat())
    print('Environment:',platform.platform(),'Python',platform.python_version())
    print('Input bytes:',len(data))
    for name,our,ref in [('SHA-256',SHA256,hashlib.sha256),('SHA3-256',SHA3_256,hashlib.sha3_256)]:
        a,ts=test(name,our,data);b,tr=test(name,ref,data)
        print(f'{name}: own={ts:.5f}s ({len(data)/1048576/ts:.3f} MiB/s); hashlib={tr:.5f}s ({len(data)/1048576/tr:.3f} MiB/s); MATCH={a==b}')
        if a!=b: raise SystemExit(1)
if __name__=='__main__':main()
