"""Bidirectional OpenSSL interoperability for ECB/CBC/CFB/OFB/CTR."""
import os
import shutil
import subprocess
import pytest
from cryptocore.modes.classic import encrypt,decrypt

OPENSSL=shutil.which('openssl')
KEY=bytes.fromhex('00112233445566778899aabbccddeeff')
IV=bytes.fromhex('0102030405060708090a0b0c0d0e0f10')


@pytest.mark.skipif(OPENSSL is None,reason='openssl CLI unavailable')
@pytest.mark.parametrize('mode',['ecb','cbc','cfb','ofb','ctr'])
@pytest.mark.parametrize('size',[0,1,15,16,17,104])
def test_our_tool_and_openssl_agree(mode,size):
    original=os.urandom(size)
    params=['-aes-128-'+mode,'-K',KEY.hex()]
    if mode!='ecb': params += ['-iv',IV.hex()]
    # openssl enc implements PKCS7 for ECB/CBC by default, stream modes don't pad
    proc=subprocess.run([OPENSSL,'enc',*params],input=original,capture_output=True,check=True)
    ours=encrypt(original,mode,KEY,None if mode=='ecb' else IV)
    assert ours==proc.stdout
    assert decrypt(proc.stdout,mode,KEY,None if mode=='ecb' else IV)==original
    reverse=subprocess.run([OPENSSL,'enc','-d',*params],input=ours,capture_output=True,check=True)
    assert reverse.stdout==original
