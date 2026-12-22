"""CSPRNG uniqueness and basic sanity checks (not NIST STS certification)."""
import pytest
from cryptocore.csprng import generate_random_bytes


def test_1000_unique_keys_and_nonces_and_salts():
    for length in (12,16):
        entries=[generate_random_bytes(length) for _ in range(1000)]
        assert len(set(entries))==1000
        assert all(len(entry)==length for entry in entries)
        bits=sum(x.bit_count() for value in entries for x in value)
        assert 0.45 <= bits/(len(entries)*length*8) <= 0.55


def test_negative_random_size():
    assert generate_random_bytes(0)==b''
    for invalid in (-1,3.14,True,'4'):
        with pytest.raises(ValueError): generate_random_bytes(invalid)
