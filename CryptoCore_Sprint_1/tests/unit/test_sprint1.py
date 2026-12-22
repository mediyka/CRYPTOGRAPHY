"""Sprint 1 acceptance tests: AES-128 ECB, PKCS#7, binary CLI."""
import os
import pytest
from cryptocore.aes import encrypt_block,decrypt_block
from cryptocore.modes.classic import encrypt,decrypt,pkcs7_pad,pkcs7_unpad
KEY=bytes.fromhex('000102030405060708090a0b0c0d0e0f')

def test_fips197_aes():
    plain=bytes.fromhex('00112233445566778899aabbccddeeff')
    encrypted=encrypt_block(KEY,plain)
    assert encrypted.hex()=='69c4e0d86a7b0430d8cdb78070b4c55a'
    assert decrypt_block(KEY,encrypted)==plain

@pytest.mark.parametrize('size',[0,1,7,15,16,17,31,32,63,255])
def test_ecb_roundtrip(size):
    data=os.urandom(size)
    cipher=encrypt(data,'ecb',KEY)
    assert len(cipher)%16==0 and len(cipher)>=16
    assert decrypt(cipher,'ecb',KEY)==data

def test_pad_validation():
    assert pkcs7_pad(b'')==bytes([16])*16
    assert pkcs7_unpad(bytes([16])*16)==b''
    with pytest.raises(ValueError):pkcs7_unpad(b'broken')
    with pytest.raises(ValueError):pkcs7_unpad(bytes([0])*16)

def test_bad_key():
    with pytest.raises(ValueError):encrypt_block(b'A'*15,b'B'*16)
    with pytest.raises(ValueError):decrypt(b'123','ecb',KEY)
