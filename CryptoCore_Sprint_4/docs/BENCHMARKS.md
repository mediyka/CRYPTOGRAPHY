# Sprint 4 TEST-6 — Performance benchmark report

**Measured on 17 and 22 December 2026.** Commands and raw logs are provided below. Both implementations processed input incrementally in 64-KiB chunks; all custom hashes matched the independent `hashlib` results.

## Measurement method

- Algorithms: student-written SHA-256, student-written SHA3-256 (Keccak), C-accelerated `hashlib` equivalents.
- Dataset: deterministic repeating bytes, two file-sized in-memory payloads (2 MiB and 4 MiB), processed via streaming updates. Benchmark timing excludes input creation and final print operations.
- System: Linux x86_64, CPython 3.13.5. Time is wall-clock `time.perf_counter()`; results depend on CPU load and system.
- Reproduce from the Sprint 4 folder: `python scripts/benchmark_hashes.py --size-mib 2` and `python scripts/benchmark_hashes.py --size-mib 4`.

| Input | Implementation | Student version | `hashlib` reference | Match |
|---|---|---:|---:|---|
| 2 MiB | SHA-256 | 6.37806 s (0.314 MiB/s) | 0.00815 s (245.360 MiB/s) | YES |
| 2 MiB | SHA3-256 | 7.41655 s (0.270 MiB/s) | 0.00833 s (239.961 MiB/s) | YES |
| 4 MiB | SHA-256 | 9.34236 s (0.428 MiB/s) | 0.00359 s (1113.683 MiB/s) | YES |
| 4 MiB | SHA3-256 | 12.54767 s (0.319 MiB/s) | 0.01252 s (319.457 MiB/s) | YES |

**Conclusion:** the interpreted, from-scratch Python implementations are substantially slower than optimized native `hashlib`. Their purpose in the course is to illustrate SHA round functions and streaming message processing, not to improve upon optimized libraries. Measurements should not be used to benchmark hardware performance because CPU load, caching, and environment differed across sessions.

## Supporting evidence

- `docs/verification/sprint4_hash_benchmarks.log` — measured 2 MiB on Dec 17.
- `docs/verification/sprint4_hash_benchmarks_4MiB.log` — measured 4 MiB on Dec 22.
- `docs/verification/sprint4_sha256_large_1025MiB.log` — 1025 MiB handwritten SHA256 using a separate optional JIT accelerator (not part of normal CLI hashing), verified byte-for-byte against `hashlib`.
- `docs/verification/sprint4_sha256_backend_equivalence.log` — 19 cross-implementation known-good length/partition checks.

Large-file note: the portable CLI SHA256 remains pure Python; the >1 GiB validation uses a second SHA256 round implementation, `scripts/sha256_jit.py`, transcribed from the handwritten algorithm and compiled by Numba. It does NOT delegate the student digest to hashlib. It is an optional performance accelerator, not a PyCryptodome substitute and not a test of the unaccelerated Python execution on >1 GiB.
