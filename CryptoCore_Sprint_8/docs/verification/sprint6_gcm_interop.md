# Sprint 6 TEST-8: GCM interoperability

OpenSSL `enc` does **not** implement AEAD GCM, so the example `openssl enc -aes-128-gcm ...` in the assignment is invalid. The project already tests the handwritten AES-GCM against `cryptography.hazmat.primitives.ciphers.aead.AESGCM` and standard NIST vectors. This is a valid independent implementation comparison but **not** a literal OpenSSL CLI TEST-8. Do not claim to have executed an impossible `openssl enc` command. For literal OpenSSL interoperability, build a small EVP-based helper program using the GCM API.
