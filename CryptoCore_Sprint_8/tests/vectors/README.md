# Cryptographic known-answer test vector references

Actual executable vectors are embedded in `tests/unit/test_aes_modes.py`, `test_hash.py`, `test_hmac.py`, `test_gcm.py` and `test_etm_kdf.py`.

- AES single-block primitive: FIPS 197 Appendix C (AES-128).
- ECB, CBC, CFB-128, OFB, CTR: NIST SP 800-38A (test vectors for AES-128).
- AES-GCM: NIST SP 800-38D authenticated encryption test cases, plus independent AESGCM comparisons.
- SHA-256: NIST FIPS 180-4 standard `""`, `"abc"`, and multi-block message examples.
- SHA3-256: NIST FIPS 202 (`""`, `"abc"`) and independent `hashlib.sha3_256` comparisons.
- HMAC-SHA256: RFC 4231 §4.2 cases 1–4.
- PBKDF2: RFC 8018 algorithm with HMAC-SHA256 and independent Python `hashlib.pbkdf2_hmac` checks. **RFC 6070 provides HMAC-SHA1 vectors instead, so its example outputs must not be used to validate SHA-256.**
