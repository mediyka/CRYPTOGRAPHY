"""Incremental end-to-end CLI acceptance tests for this sprint."""
import io
from contextlib import redirect_stdout,redirect_stderr
from cryptocore.cli import main
from pathlib import Path
import pytest
import os

KEY='00112233445566778899aabbccddeeff'
SUPPORTED_MODES = ['ecb', 'cbc', 'cfb', 'ofb', 'ctr', 'gcm', 'etm']
STAGE = 6

def run(*args,ok=True):
    output,errors=io.StringIO(),io.StringIO()
    with redirect_stdout(output),redirect_stderr(errors):
        try: rc=main(list(args))
        except SystemExit as exc: rc=exc.code
    if ok: assert rc==0,(args,output.getvalue(),errors.getvalue())
    else: assert rc!=0,(args,output.getvalue(),errors.getvalue())
    return output.getvalue()

@pytest.mark.parametrize('mode',SUPPORTED_MODES)
def test_cli_roundtrip(tmp_path,mode):
    p=tmp_path/'source.bin'; p.write_bytes(os.urandom(123)+b'\x00\xff')
    c=tmp_path/'cipher.bin'; d=tmp_path/'decrypted.bin'
    aad=['--aad','aabbcc'] if mode in ('gcm','etm') else []
    cmd=['--algorithm','aes','--mode',mode,'--key',KEY]
    run(*cmd,'--encrypt','--input',str(p),'--output',str(c),*aad)
    run(*cmd,'--decrypt','--input',str(c),'--output',str(d),*aad)
    assert d.read_bytes()==p.read_bytes()

@pytest.mark.skipif(STAGE < 3,reason='Automatic key generation added in Sprint 3')
def test_generated_key(tmp_path):
    p=tmp_path/'plain'; p.write_bytes(b'Hello')
    c=tmp_path/'cipher';d=tmp_path/'dec'
    stdout=run('--algorithm','aes','--mode','ecb','--encrypt','--input',str(p),'--output',str(c))
    key=stdout.split('Generated random key: ')[1].splitlines()[0]
    assert len(key)==32
    run('--algorithm','aes','--mode','ecb','--decrypt','--key',key,'--input',str(c),'--output',str(d))
    assert p.read_bytes()==d.read_bytes()

@pytest.mark.skipif(STAGE < 4,reason='Digest added in Sprint 4')
def test_hash(tmp_path):
    import hashlib
    p=tmp_path/'plain';p.write_bytes(b'abc')
    assert run('dgst','--algorithm','sha256','--input',str(p)).startswith(hashlib.sha256(b'abc').hexdigest())

@pytest.mark.skipif(STAGE < 5,reason='HMAC added in Sprint 5')
def test_hmac(tmp_path):
    import hmac
    p=tmp_path/'plain';p.write_bytes(b'abc')
    ref=tmp_path/'hmac.txt'
    run('dgst','--algorithm','sha256','--hmac','--key',KEY,'--input',str(p),'--output',str(ref))
    run('dgst','--algorithm','sha256','--hmac','--key',KEY,'--input',str(p),'--verify',str(ref))
    p.write_bytes(b'ABC')
    run('dgst','--algorithm','sha256','--hmac','--key',KEY,'--input',str(p),'--verify',str(ref),ok=False)

@pytest.mark.skipif(STAGE < 6,reason='Authenticated encryption added in Sprint 6')
def test_gcm_fail_closed(tmp_path):
    p=tmp_path/'plain';p.write_bytes(b'Secret')
    c=tmp_path/'cipher';d=tmp_path/'decrypted'
    cmd=['--algorithm','aes','--mode','gcm','--key',KEY]
    run(*cmd,'--encrypt','--input',str(p),'--output',str(c),'--aad','aabb')
    run(*cmd,'--decrypt','--input',str(c),'--output',str(d),'--aad','ccdd',ok=False)
    assert not d.exists()

@pytest.mark.skipif(STAGE < 7,reason='PBKDF2 added in Sprint 7')
def test_derive(tmp_path):
    import hashlib
    result=run('derive','--password','password','--salt','73616c74','--iterations','2','--length','32')
    assert result.split()[0]==hashlib.pbkdf2_hmac('sha256',b'password',b'salt',2,32).hex()
