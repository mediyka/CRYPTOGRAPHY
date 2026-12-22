"""End-to-end subprocess tests for all seven cryptographic sprints."""
import hashlib
import hmac
import io
from contextlib import redirect_stdout, redirect_stderr
from types import SimpleNamespace
from cryptocore.cli import main
import os
import subprocess
import sys
from pathlib import Path
import pytest

KEY='00112233445566778899aabbccddeeff'
BASE=[sys.executable,'-m','cryptocore']


def run(*args,ok=True):
    """Exercise the complete CLI parser and file pipeline without Python startup per case."""
    out,err=io.StringIO(),io.StringIO()
    with redirect_stdout(out),redirect_stderr(err):
        try:
            rc=main(list(args))
        except SystemExit as exc:
            rc=exc.code
    result=SimpleNamespace(returncode=rc,stdout=out.getvalue(),stderr=err.getvalue())
    if ok:
        assert rc==0,(result.stdout,result.stderr,args)
    else:
        assert rc!=0,(result.stdout,result.stderr,args)
    return result


def test_subprocess_entrypoint():
    proc=subprocess.run([*BASE,'--help'],capture_output=True,text=True)
    assert proc.returncode==0 and '--algorithm' in proc.stdout


@pytest.mark.parametrize('mode',['ecb','cbc','cfb','ofb','ctr','gcm','etm'])
@pytest.mark.parametrize('size',[17])
def test_all_modes_roundtrip(tmp_path,mode,size):
    plaintext=tmp_path/'original.bin'
    encrypted=tmp_path/'cipher.bin'
    decrypted=tmp_path/'decrypted.bin'
    payload=os.urandom(size)
    plaintext.write_bytes(payload)
    aad=['--aad','aabbcc'] if mode in ('gcm','etm') else []
    run('--algorithm','aes','--mode',mode,'--encrypt','--key',KEY,
        '--input',str(plaintext),'--output',str(encrypted),*aad)
    run('--algorithm','aes','--mode',mode,'--decrypt','--key',KEY,
        '--input',str(encrypted),'--output',str(decrypted),*aad)
    assert decrypted.read_bytes()==payload
    if mode=='gcm':assert len(encrypted.read_bytes())==12+size+16
    if mode=='etm':assert len(encrypted.read_bytes())==16+size+32
    if mode in ('cfb','ofb','ctr'):assert len(encrypted.read_bytes())==16+size


def test_generated_key_and_invalid_inputs(tmp_path):
    p=tmp_path/'src';c=tmp_path/'enc';d=tmp_path/'dec'
    p.write_bytes(b'Hello!')
    r=run('--algorithm','aes','--mode','cbc','--encrypt','--input',str(p),'--output',str(c))
    prefix='[INFO] Generated random key: '
    assert r.stdout.count(prefix)==1
    generated=r.stdout.split(prefix)[1].splitlines()[0]
    assert len(generated)==32
    run('--algorithm','aes','--mode','cbc','--decrypt','--key',generated,'--input',str(c),'--output',str(d))
    assert d.read_bytes()==p.read_bytes()
    run('--algorithm','aes','--mode','cbc','--decrypt','--input',str(c),'--output',str(d),ok=False)
    run('--algorithm','aes','--mode','cbc','--encrypt','--key','abc','--input',str(p),'--output',str(c),ok=False)
    run('--algorithm','aes','--mode','cbc','--encrypt','--key',KEY,'--iv','00'*16,
        '--input',str(p),'--output',str(c),ok=False)
    run('--algorithm','aes','--mode','cbc','--encrypt','--key',KEY,
        '--input',str(p),'--output',str(p),ok=False)
    run('--algorithm','aes','--mode','cbc','--encrypt','--key',KEY,
        '--input',str(p)+'-missing','--output',str(c),ok=False)
    run('--algorithm','aes','--mode','cbc','--decrypt','--key',KEY,
        '--input',str(p),'--output',str(d),ok=False)


@pytest.mark.parametrize('mode',['gcm','etm'])
def test_auth_failed_no_output(tmp_path,mode):
    p=tmp_path/'src';c=tmp_path/'enc';d=tmp_path/'must-not-appear'
    p.write_bytes(b'Sensitive data')
    run('--algorithm','aes','--mode',mode,'--encrypt','--key',KEY,
        '--input',str(p),'--output',str(c),'--aad','aabb')
    run('--algorithm','aes','--mode',mode,'--decrypt','--key',KEY,
        '--input',str(c),'--output',str(d),'--aad','ccdd',ok=False)
    assert not d.exists()
    d.write_bytes(b'UNCHANGED EXISTING DATA')
    wire=bytearray(c.read_bytes());wire[-1]^=1;c.write_bytes(wire)
    run('--algorithm','aes','--mode',mode,'--decrypt','--key',KEY,
        '--input',str(c),'--output',str(d),'--aad','aabb',ok=False)
    assert d.read_bytes()==b'UNCHANGED EXISTING DATA'
    assert not list(tmp_path.glob('.cryptocore-*'))


def test_dgst_sha256_sha3_and_hmac(tmp_path):
    p=tmp_path/'doc.bin';p.write_bytes(os.urandom(8199))
    for algo,hash_fn in [('sha256',hashlib.sha256),('sha3-256',hashlib.sha3_256)]:
        v=run('dgst','--algorithm',algo,'--input',str(p)).stdout
        assert v.startswith(hash_fn(p.read_bytes()).hexdigest()+'  ')
        ref=tmp_path/'ref.txt';ref.write_text(v)
        run('dgst','--algorithm',algo,'--input',str(p),'--verify',str(ref))
    mac=run('dgst','--algorithm','sha256','--hmac','--key',KEY,'--input',str(p)).stdout
    assert mac.startswith(hmac.digest(bytes.fromhex(KEY),p.read_bytes(),'sha256').hex())
    ref=tmp_path/'mac.txt';ref.write_text(mac)
    run('dgst','--algorithm','sha256','--hmac','--key',KEY,'--input',str(p),'--verify',str(ref))
    p.write_bytes(p.read_bytes()+b'x')
    run('dgst','--algorithm','sha256','--hmac','--key',KEY,'--input',str(p),'--verify',str(ref),ok=False)
    run('dgst','--algorithm','sha256','--hmac','--key','aa'*16,'--input',str(p),'--verify',str(ref),ok=False)
    run('dgst','--algorithm','sha3-256','--hmac','--key',KEY,'--input',str(p),ok=False)


def test_derive_with_binary_output(tmp_path):
    key_file=tmp_path/'derived.bin'
    args=['derive','--password','password','--salt','73616c74','--iterations','21','--length','45','--output',str(key_file)]
    result=run(*args)
    ref=hashlib.pbkdf2_hmac('sha256',b'password',b'salt',21,45)
    assert result.stdout.split()[0]==ref.hex()
    assert result.stdout.split()[1]=='73616c74'
    assert key_file.read_bytes()==ref
    run('derive','--password','password','--salt','not-hex',ok=False)
    run('derive','--password','password','--iterations','-2',ok=False)


def test_derive_password_env_and_file(tmp_path,monkeypatch):
    p=tmp_path/'passfile';p.write_bytes(b'pass\x00word')
    r=run('derive','--password-file',str(p),'--salt','00','--iterations','1','--length','32')
    assert r.stdout.split()[0]==hashlib.pbkdf2_hmac('sha256',b'pass\x00word',b'\x00',1,32).hex()
    # Password env source must be used explicitly, not printed in process arguments.
    monkeypatch.setenv('MY_TEST_PASSWORD','password123')
    r=run('derive','--password-env','MY_TEST_PASSWORD','--salt','00','--iterations','1')
    assert r.stdout.split()[0]==hashlib.pbkdf2_hmac('sha256',b'password123',b'\x00',1).hex()


@pytest.mark.parametrize('mode',['gcm','etm'])
def test_aad_file_and_nonce_raw(tmp_path,mode):
    p=tmp_path/'plain'; p.write_bytes(b'Hello'*101)
    af=tmp_path/'aad'; af.write_bytes(os.urandom(135_008))
    c=tmp_path/'cipher'; d=tmp_path/'dec'
    run('--algorithm','aes','--mode',mode,'--encrypt','--key',KEY,
        '--input',str(p),'--output',str(c),'--aad-file',str(af))
    wire=c.read_bytes()
    nonce_len=12 if mode=='gcm' else 16
    header=wire[:nonce_len]
    raw=tmp_path/'raw';raw.write_bytes(wire[nonce_len:])
    flag='--nonce' if mode=='gcm' else '--iv'
    run('--algorithm','aes','--mode',mode,'--decrypt','--key',KEY,
        '--input',str(raw),'--output',str(d),'--aad-file',str(af),flag,header.hex())
    assert d.read_bytes()==p.read_bytes()
    af.write_bytes(b'Wrong associated file')
    run('--algorithm','aes','--mode',mode,'--decrypt','--key',KEY,
        '--input',str(c),'--output',str(d),'--aad-file',str(af),ok=False)
    assert d.read_bytes()==p.read_bytes()  # pre-existing output unmodified
