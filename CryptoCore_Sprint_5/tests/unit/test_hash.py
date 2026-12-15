"""SHA-256 FIPS 180-4 and SHA3-256 FIPS 202 known answers and chunking."""
import hashlib
import os
import pytest
from cryptocore.hash import SHA256,SHA3_256


@pytest.mark.parametrize('hash_type,reference',[(SHA256,hashlib.sha256),(SHA3_256,hashlib.sha3_256)])
@pytest.mark.parametrize('n',[0,1,3,7,55,56,63,64,65,127,135,136,137,255,1024,6543])
def test_hash_matches_reference(hash_type,reference,n):
    data=bytes(i%251 for i in range(n))
    assert hash_type(data).digest()==reference(data).digest()
    hasher=hash_type()
    for i in range(0,len(data),19):
        hasher.update(data[i:i+19])
    assert hasher.hexdigest()==reference(data).hexdigest()
    assert hasher.copy().hexdigest()==hasher.hexdigest()
    assert hasher.hexdigest()==hasher.hexdigest()  # digest must be non-destructive


def test_sha256_known_answers():
    assert SHA256().hexdigest()=='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    assert SHA256(b'abc').hexdigest()=='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    message=b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'
    assert SHA256(message).hexdigest()=='248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'


def test_sha3_known_answers():
    assert SHA3_256().hexdigest()=='a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a'
    assert SHA3_256(b'abc').hexdigest()=='3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532'


def test_avalanche_effect():
    a=SHA256(b'Hello, world!').digest()
    b=SHA256(b'Hello, world?').digest()
    flips=sum((x^y).bit_count() for x,y in zip(a,b))
    assert 85<=flips<=171


def test_large_chunked_sha256():
    data=os.urandom(1_000_000)
    ours=SHA256()
    for i in range(0,len(data),8192): ours.update(data[i:i+8192])
    assert ours.hexdigest()==hashlib.sha256(data).hexdigest()
