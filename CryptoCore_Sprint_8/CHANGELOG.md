# CHANGELOG

## [1.0.0] — 2026-12-01

- **Sprint 1:** packaging/CLI, AES-128 ECB, PKCS#7 and binary file I/O.
- **Sprint 2:** student-written CBC, CFB-128, OFB, CTR; secure random 16-byte IV header and raw-IV decryption.
- **Sprint 3:** CSPRNG module for keys, IVs and nonces; generated-key CLI.
- **Sprint 4:** streaming from-scratch SHA-256 and SHA3-256; `dgst` subcommand.
- **Sprint 5:** from-scratch HMAC-SHA256, hex keys, `--verify` and HMAC stream I/O.
- **Sprint 6:** from-scratch AES-GCM/optimized GHASH and Encrypt-then-MAC, AAD/AAD-file, authenticated decryption with no plaintext output on failure.
- **Sprint 7:** manual PBKDF2-HMAC-SHA256, optional native SHA-256 compression backend for higher iteration throughput, deterministic context-based key hierarchy and `derive` CLI.
- **Sprint 8:** unit/integration/OpenSSL tests, API/user/developer/testing docs, security and contribution notes.
