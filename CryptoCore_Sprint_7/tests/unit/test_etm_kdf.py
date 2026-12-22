"""PBKDF2-HMAC-SHA256 reference tests, context separation and EtM checks."""
import hashlib
import os
import pytest
from cryptocore.kdf import pbkdf2_hmac_sha256,derive_key
from cryptocore.aead.etm import etm_encrypt_raw,etm_decrypt_raw
from cryptocore.aead.gcm import AuthenticationError


def test_pbkdf2_sha256_known_vectors():
    # RFC 6070's values are HMAC-SHA1; these SHA-256 vectors use standard reference.
    assert pbkdf2_hmac_sha256(b'password',b'salt',1,20).hex()=='120fb6cffcf8b32c43e7225256c4f837a86548c9'
    assert pbkdf2_hmac_sha256(b'password',b'salt',2,32,pure_python=True).hex()=='ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43'


@pytest.mark.parametrize('iterations',[1,2,10,101])
@pytest.mark.parametrize('dklen',[1,16,32,33,64,100])
def test_pbkdf2_matches_hashlib(iterations,dklen):
    password=b'long long password with \x00 bytes\x00'
    salt=b'\x00salt\xff\x00'
    result=pbkdf2_hmac_sha256(password,salt,iterations,dklen)
    assert result==hashlib.pbkdf2_hmac('sha256',password,salt,iterations,dklen)


def test_pbkdf2_negative_arguments():
    for iterations,length in [(0,32),(10,0),(-1,30)]:
        with pytest.raises(ValueError):pbkdf2_hmac_sha256(b'pw',b'salt',iterations,length)


def test_key_hierarchy_separation():
    key=os.urandom(16)
    a=derive_key(key,'encryption',16)
    b=derive_key(key,'authentication',32)
    assert a!=b[:16]
    assert a==derive_key(key,'encryption',16)
    assert len(derive_key(key,'extra',100))==100
    with pytest.raises(ValueError):derive_key(key,'',32)


def test_etm_roundtrip_and_tamper():
    key=os.urandom(16);iv=os.urandom(16)
    aad=b'context';message=b'Confidential payload'*8
    cipher,tag=etm_encrypt_raw(key,iv,message,aad)
    assert len(cipher)==len(message) and len(tag)==32
    assert etm_decrypt_raw(key,iv,cipher,tag,aad)==message
    with pytest.raises(AuthenticationError):etm_decrypt_raw(key,iv,cipher,tag,b'other')
    with pytest.raises(AuthenticationError):etm_decrypt_raw(key,iv,bytes([cipher[0]^1])+cipher[1:],tag,aad)
    with pytest.raises(AuthenticationError):etm_decrypt_raw(os.urandom(16),iv,cipher,tag,aad)


def test_pbkdf2_reference_and_accelerated_backends_identical():
    p=b'password';s=b'salt'
    assert pbkdf2_hmac_sha256(p,s,127,65,pure_python=True)==pbkdf2_hmac_sha256(p,s,127,65)
