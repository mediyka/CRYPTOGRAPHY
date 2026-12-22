"""Sprint 6 Encrypt-then-MAC tests."""
import os
import pytest
from cryptocore.aead.etm import etm_encrypt_raw,etm_decrypt_raw
from cryptocore.aead.gcm import AuthenticationError

def test_etm_encryption_authentication():
    key=os.urandom(16);iv=os.urandom(16)
    plain=b'Message with authentication'*5
    aad=b'context'; c,t=etm_encrypt_raw(key,iv,plain,aad)
    assert len(c)==len(plain) and len(t)==32
    assert etm_decrypt_raw(key,iv,c,t,aad)==plain
    with pytest.raises(AuthenticationError):etm_decrypt_raw(key,iv,c,t,b'wrong')
    with pytest.raises(AuthenticationError):etm_decrypt_raw(key,iv,c,t[:-1]+bytes([t[-1]^1]),aad)
