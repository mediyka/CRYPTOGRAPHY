"""AES/FIPS-197 and NIST SP 800-38A mode vectors plus negative tests."""
import os
import pytest
from cryptocore.aes import encrypt_block,decrypt_block
from cryptocore.modes.classic import ModeContext,encrypt,decrypt,pkcs7_pad,pkcs7_unpad

KEY = bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')
IV = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
P = bytes.fromhex('6bc1bee22e409f96e93d7e117393172a')


def test_aes_fips197():
    key=bytes.fromhex('000102030405060708090a0b0c0d0e0f')
    p=bytes.fromhex('00112233445566778899aabbccddeeff')
    expected=bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
    assert encrypt_block(key,p)==expected
    assert decrypt_block(key,expected)==p


@pytest.mark.parametrize('mode,iv,expected',[
    ('ecb',None,'3ad77bb40d7a3660a89ecaf32466ef97'),
    ('cbc',IV,'7649abac8119b246cee98e9b12e9197d'),
    ('cfb',IV,'3b3fd92eb72dad20333449f8e83cfb4a'),
    ('ofb',IV,'3b3fd92eb72dad20333449f8e83cfb4a'),
    ('ctr',bytes.fromhex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'), '874d6191b620e3261bef6864990db6ce'),
])
def test_nist_first_block(mode,iv,expected):
    result=encrypt(P,mode,KEY,iv)
    assert result[:16].hex()==expected
    assert decrypt(result,mode,KEY,iv)==P


@pytest.mark.parametrize('mode', ['ecb','cbc','cfb','ofb','ctr'])
@pytest.mark.parametrize('n', [0,1,7,15,16,17,31,32,63,64,80,127,255])
def test_roundtrip_all_lengths(mode,n):
    key=os.urandom(16)
    iv=None if mode=='ecb' else os.urandom(16)
    content=os.urandom(n)
    result=encrypt(content,mode,key,iv)
    assert decrypt(result,mode,key,iv)==content
    if mode in ('cfb','ofb','ctr'):
        assert len(result)==n
    else:
        assert len(result)%16==0 and len(result)>=16


def test_pkcs7_validation():
    assert pkcs7_pad(b'') == bytes([16])*16
    assert pkcs7_unpad(bytes([16])*16)==b''
    with pytest.raises(ValueError):
        pkcs7_unpad(b'bad')
    with pytest.raises(ValueError):
        pkcs7_unpad(bytes([0])*16)
    with pytest.raises(ValueError):
        pkcs7_unpad(b'\x00'*14+b'\x01\x02')


def test_invalid_key_and_iv():
    with pytest.raises(ValueError): encrypt_block(b'0'*15,b'0'*16)
    with pytest.raises(ValueError): decrypt_block(b'0'*16,b'0'*17)
    with pytest.raises(ValueError): ModeContext('cbc',b'0'*16,b'1'*15)
    with pytest.raises(ValueError): ModeContext('ecb',b'0'*16,b'1'*16)
    with pytest.raises(ValueError): ModeContext('unsupported',b'0'*16,None)


def test_bad_ecb_length_and_padding():
    with pytest.raises(ValueError): decrypt(b'', 'ecb',KEY)
    with pytest.raises(ValueError): decrypt(b'garbage','ecb',KEY)
    # AES decrypt of a valid full block with all-zero last byte -> invalid PKCS7
    with pytest.raises(ValueError): decrypt(encrypt_block(KEY,b'\x00'*16),'ecb',KEY)


def test_streaming_across_random_boundaries():
    key,iv=os.urandom(16),os.urandom(16)
    plain=os.urandom(113)
    for mode in ('ecb','cbc','cfb','ofb','ctr'):
        state=ModeContext(mode,key,None if mode=='ecb' else iv)
        blocks=[plain[:1],plain[1:12],plain[12:59],plain[59:60],plain[60:]]
        encrypted=b''.join(state.update(x) for x in blocks)+state.finalize()
        assert encrypted==encrypt(plain,mode,key,None if mode=='ecb' else iv)
        state=ModeContext(mode,key,None if mode=='ecb' else iv,decrypt=True)
        decrypted=b''.join(state.update(encrypted[i:i+7]) for i in range(0,len(encrypted),7))+state.finalize()
        assert decrypted==plain
