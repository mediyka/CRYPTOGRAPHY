"""RFC 4231 test vectors 1-4 and key/streaming edge cases."""
import hmac
import hashlib
import pytest
from cryptocore.mac.hmac import HMACSHA256,hmac_sha256


@pytest.mark.parametrize('key,data,expected',[
    (b'\x0b'*20,b'Hi There','b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'),
    (b'Jefe',b'what do ya want for nothing?','5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'),
    (b'\xaa'*20,b'\xdd'*50,'773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'),
    (bytes(range(1,26)),b'\xcd'*50,'82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b'),
])
def test_rfc4231(key,data,expected):
    assert hmac_sha256(key,data).hex()==expected
    assert hmac_sha256(key,data)==hmac.new(key,data,hashlib.sha256).digest()


@pytest.mark.parametrize('key_size',[0,1,16,64,65,100,256])
def test_key_sizes(key_size):
    key=b'x'*key_size
    data=b'x'*1000
    mac=HMACSHA256(key)
    for i in range(0,len(data),13):mac.update(data[i:i+13])
    assert mac.digest()==hmac.digest(key,data,'sha256')
    assert HMACSHA256(key,data).digest()==mac.copy().digest()
