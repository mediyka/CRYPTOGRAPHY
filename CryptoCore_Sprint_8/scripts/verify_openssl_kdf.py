"""Independent PBKDF2-HMAC-SHA256 check using OpenSSL EVP_KDF CLI."""
import hashlib, subprocess, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256

def check():
    vectors=[(b"password",b"salt",1,32),(b"password",b"salt",1000,32),(b"password",b"salt",100000,32), (b"another password",b"NIST-test-salt",4096,48)]
    for password,salt,iterations,dklen in vectors:
        opts=["openssl","kdf","-keylen",str(dklen),"-kdfopt","digest:SHA256","-kdfopt","hexpass:"+password.hex(),"-kdfopt","hexsalt:"+salt.hex(),"-kdfopt","iter:"+str(iterations),"PBKDF2"]
        proc=subprocess.run(opts,capture_output=True,text=True,check=True)
        official=bytes.fromhex(proc.stdout.replace(":", "").strip())
        custom=pbkdf2_hmac_sha256(password,salt,iterations,dklen)
        reference=hashlib.pbkdf2_hmac('sha256',password,salt,iterations,dklen)
        assert custom==official==reference, 'PBKDF2 mismatch!'
        print(f'PASS: c={iterations}, dkLen={dklen}; CryptoCore=OpenSSL=hashlib; {custom.hex()}')
    print('All independent OpenSSL PBKDF2 comparisons passed')
if __name__=='__main__': check()
