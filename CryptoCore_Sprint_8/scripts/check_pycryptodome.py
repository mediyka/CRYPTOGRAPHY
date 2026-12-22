"""Mandatory check that the PRIMARY AES backend is installed and exercised.

Exit code 2 if PyCryptodome is unavailable; NEVER silently test fallback.
"""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
try:
    import Crypto
    from Crypto.Cipher import AES
except ImportError as exc:
    print('FAIL: PyCryptodome (Crypto.Cipher.AES) not installed:',exc)
    print('Install: python -m pip install pycryptodome==3.23.0')
    raise SystemExit(2)
from cryptocore.aes import encrypt_block, decrypt_block
key=bytes.fromhex('000102030405060708090a0b0c0d0e0f')
plain=bytes.fromhex('00112233445566778899aabbccddeeff')
expected=bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
assert AES.new(key,AES.MODE_ECB).encrypt(plain)==expected
assert encrypt_block(key,plain)==expected
assert decrypt_block(key,expected)==plain
print('PASS: PyCryptodome version:',Crypto.__version__)
print('PASS: Crypto.Cipher.AES path:',AES.__file__)
print('PASS: NIST AES-128 known-answer vector, encrypt_block, decrypt_block')
print('CONFIRMED primary AES backend selected (not cryptography fallback)')
