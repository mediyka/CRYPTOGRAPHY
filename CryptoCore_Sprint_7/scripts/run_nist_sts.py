"""Run the OFFICIAL NIST SP800-22 STS 'assess' on 10 MB from our CSPRNG.

Install/build NIST STS externally first (see docs/NIST_STS.md).
This runner does NOT implement or simulate statistical tests.
"""
import argparse
import datetime
import hashlib
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptocore.csprng import generate_random_bytes

FAMILIES = [
    'Frequency','BlockFrequency','CumulativeSums','Runs','LongestRun',
    'Rank','FFT','NonOverlappingTemplate','OverlappingTemplate',
    'Universal','ApproximateEntropy','RandomExcursions',
    'RandomExcursionsVariant','Serial','LinearComplexity'
]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sts-dir',required=True,type=Path, help='Official NIST STS directory containing assess')
    p.add_argument('--data',default='nist_test_data.bin',type=Path, help='10,000,000-byte binary input; regenerated if missing')
    p.add_argument('--result-dir',default='docs/verification/nist_sts_official',type=Path)
    p.add_argument('--timeout',type=int,default=3600)
    a=p.parse_args()
    root=a.sts_dir.resolve(); assess=root/'assess'
    data=a.data.resolve(); result=a.result_dir.resolve()
    result.mkdir(parents=True,exist_ok=True)
    if not assess.is_file():
        p.error(f'NIST assess not found at {assess}; install official STS first (NOT a test failure).')
    if not data.exists():
        print('Generating 10 MB via CryptoCore generate_random_bytes')
        with data.open('wb') as f:
            for _ in range(10):
                f.write(generate_random_bytes(1_000_000))
    if data.stat().st_size != 10_000_000:
        p.error(f'Expected exactly 10,000,000 bytes; got {data.stat().st_size}')
    source_report=root/'experiments'/'AlgorithmTesting'/'finalAnalysisReport.txt'
    if source_report.exists():
        source_report.unlink()  # never confuse previous results with this run
    sha=hashlib.sha256()
    with data.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):
            sha.update(chunk)
    params=f'''Date UTC: {datetime.datetime.now(datetime.timezone.utc).isoformat()}\nTool: official NIST SP 800-22 assess\nInput: {data}\nBytes: 10000000\nSHA-256: {sha.hexdigest()}\nBits per stream: 1000000\nBitstreams: 80\nMode: binary\nTests selected: all 15 families\n'''
    (result/'run_parameters.txt').write_text(params,encoding='utf-8')
    # Interactive prompt order is documented in upstream NIST STS README.
    responses=f'0\n{data}\n1\n0\n80\n1\n'
    start=time.monotonic()
    try:
        proc=subprocess.run([str(assess),'1000000'],cwd=root,input=responses,text=True,
                            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=a.timeout)
    except subprocess.TimeoutExpired as e:
        (result/'console.log').write_text(str(e),encoding='utf-8')
        raise SystemExit('NIST STS timed out; no PASS claim') from e
    (result/'console.log').write_text(proc.stdout,encoding='utf-8',errors='replace')
    if proc.returncode != 0:
        raise SystemExit(f'NIST assess failed code {proc.returncode}; see console.log (no PASS claim)')
    if not source_report.is_file() or source_report.stat().st_size == 0:
        raise SystemExit('NIST completed but finalAnalysisReport.txt was not generated (no PASS claim)')
    shutil.copyfile(source_report,result/'finalAnalysisReport.txt')
    report=source_report.read_text(encoding='utf-8',errors='replace')
    found=[]
    import re
    for name in FAMILIES:
        # Match the family name as a full word (avoid `Runs` within other names).
        if re.search(r'(?<![A-Za-z])'+re.escape(name)+r'(?![A-Za-z])',report):
            found.append(name)
    family_summary='\n'.join(f'{name}: {"PRESENT" if name in found else "MISSING/NOT APPLICABLE"}' for name in FAMILIES)
    (result/'family_presence.txt').write_text(family_summary+'\n',encoding='utf-8')
    print(params)
    print('Duration seconds:',round(time.monotonic()-start,3))
    print('Families found in report:',len(found),'/',len(FAMILIES))
    print(family_summary)
    print('Official report:',result/'finalAnalysisReport.txt')
    # Some Random Excursions rows may be omitted on certain datasets.
    # Do NOT claim universal pass based only on presence. The authoritative
    # report contains per-test p-values and pass proportions.

if __name__=='__main__':
    main()
