"""NIST SP 800-38D vectors and independent cryptography AESGCM checks."""
import os
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptocore.aead.gcm import (GHASH,GCM,AuthenticationError,
    gcm_encrypt_raw,gcm_decrypt_raw)


@pytest.mark.parametrize('plaintext,ciphertext,tag',[
    ('','','58e2fccefa7e3061367f1d57a4e7455a'),
    ('00000000000000000000000000000000','0388dace60b6a392f328c2b971b2fe78','ab6e47d42cec13bdf53a67b21257bddf'),
])
def test_nist_gcm(plaintext,ciphertext,tag):
    key=bytes(16);nonce=bytes(12)
    c,t=gcm_encrypt_raw(key,nonce,bytes.fromhex(plaintext))
    assert c.hex()==ciphertext and t.hex()==tag
    assert gcm_decrypt_raw(key,nonce,c,t)==bytes.fromhex(plaintext)


@pytest.mark.parametrize('n,a',[(0,0),(1,3),(16,0),(17,18),(197,65),(1025,4096)])
@pytest.mark.parametrize('nonce_size',[8,12,16,24])
def test_independent_aesgcm(n,a,nonce_size):
    key=os.urandom(16)
    nonce=os.urandom(nonce_size)
    data=os.urandom(n); aad=os.urandom(a)
    c,t=gcm_encrypt_raw(key,nonce,data,aad)
    assert c+t==AESGCM(key).encrypt(nonce,data,aad)
    assert gcm_decrypt_raw(key,nonce,c,t,aad)==data


def test_gcm_high_level_and_authentication_failures():
    key=os.urandom(16)
    wrapper=GCM(key)
    assert len(wrapper.nonce)==12
    result=wrapper.encrypt(b'Top secret',b'header')
    assert GCM(key).decrypt(result,b'header')==b'Top secret'
    for changed in (result[:12]+bytes([result[12]^1])+result[13:],
                    result[:-1]+bytes([result[-1]^1])):
        with pytest.raises(AuthenticationError): GCM(key).decrypt(changed,b'header')
    with pytest.raises(AuthenticationError): GCM(key).decrypt(result,b'wrong')
    with pytest.raises(AuthenticationError): GCM(key).decrypt(result[:-18])
    with pytest.raises(AuthenticationError): gcm_decrypt_raw(key,result[:12],result[12:-16],b'0'*8,b'header')


def test_ghash_chunked_matches_one_shot():
    h=os.urandom(16)
    aad=os.urandom(211)
    c=os.urandom(331)
    normal=GHASH(h)
    normal.update_aad(aad)
    normal.update_ciphertext(c)
    chunked=GHASH(h)
    for i in range(0,len(aad),17):chunked.update_aad(aad[i:i+17])
    for i in range(0,len(c),37):chunked.update_ciphertext(c[i:i+37])
    assert chunked.digest()==normal.digest()
    with pytest.raises(ValueError):chunked.update_aad(b'additional')
