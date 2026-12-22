# Sprint 8 final verification status — 2026-12-22

| Requirement | State | Evidence |
|--|--|--|
| SHA-256 on >1GiB, Sprint 4 TEST-4 | PASS, manual SHA-256 rounds with optional JIT acceleration | `sprint4_sha256_large_1025MiB.log` |
| Sprint 8 TEST-7 large file | PASS, separately run SHA256JIT test on 1025 MiB | `sprint8_large_file_test.log` |
| Portable student SHA256 vs JIT vs hashlib | PASS, 19 test lengths/chunk splits | `sprint8_sha256_backend_equivalence.log` |
| Sprint 4 TEST-6 | PASS, benchmarks on 2 and 4 MiB | `../BENCHMARKS.md` |
| Sprint 7 TEST-4 OpenSSL KDF | PASS, four vectors | `sprint7_openssl_kdf_2026-12-22.log` |
| Sprint 6 TEST-8 GCM comparison | Independent `cryptography.AESGCM` reference; OpenSSL `enc` has no AEAD support | `sprint6_gcm_interop.md` |
| Sprint 3 NIST STS | **NOT EXECUTED** locally, pending external assess | `../NIST_STS.md`, GitHub Actions |
| PyCryptodome primary backend | **NOT EXECUTED** locally; library not installed | `scripts/check_pycryptodome.py`, GitHub Actions |

Run all local ordinary tests with `python -m pytest -q tests`. These do not replace the two pending external checks. The optional Numba JIT SHA256 rounds are separate from the portable handwritten SHA256 class, which remains the CLI default.
