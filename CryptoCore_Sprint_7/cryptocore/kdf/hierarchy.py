"""Context-separated deterministic key hierarchy based on HMAC-SHA256."""
from ..mac.hmac import hmac_sha256


def derive_key(master_key: bytes, context: str | bytes, length: int = 32) -> bytes:
    """Derive arbitrary-length output using HMAC(master, context || uint32_be(i)).

    This is the course-specified key hierarchy, *not* standard RFC 5869 HKDF.
    Caller must use different nonempty contexts for different key purposes.
    """
    if not master_key:
        raise ValueError("Master key may not be empty")
    if isinstance(context,str):
        context = context.encode("utf-8")
    if not isinstance(context,bytes) or not context:
        raise ValueError("Context must be a nonempty string or byte sequence")
    if isinstance(length,bool) or not isinstance(length,int) or length < 1 or length > (2**32-1)*32:
        raise ValueError("Invalid derived key length")
    output = bytearray()
    for counter in range(1, (length+31)//32+1):
        output.extend(hmac_sha256(master_key, context + counter.to_bytes(4,"big")))
    return bytes(output[:length])
