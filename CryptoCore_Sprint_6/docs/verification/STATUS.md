# Sprint 4 verification status — 2026-12-22

- TEST-4 (hash data larger than 1 GiB): **PASS for student's SHA-256 rounds with optional Numba JIT**. File length 1,074,790,400 bytes (1025 MiB), custom digest equal to hashlib. See `sprint4_sha256_large_1025MiB.log`. Portable Python SHA256 is not separately timed on 1+GiB.
- JIT vs portable student SHA256 vs hashlib: **PASS on 19 edge lengths, split input**. See `sprint4_sha256_backend_equivalence.log`.
- TEST-6 (benchmarks): **COMPLETED**; read `../BENCHMARKS.md` and the 2-MiB/4-MiB raw logs.
- NIST STS: **NOT RUN**; read `../NIST_STS.md` (separate Sprint 3 requirement).
- PyCryptodome: **NOT VERIFIED** locally; run `python scripts/check_pycryptodome.py` after installing it, or use supplied GitHub Actions workflows.
