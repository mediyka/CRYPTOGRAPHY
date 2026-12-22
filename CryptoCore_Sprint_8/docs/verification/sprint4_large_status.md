# Sprint 4 TEST-4 and TEST-6

`python scripts/benchmark_hashes.py --size-mib 2` measures the handwritten streaming SHA-256 and SHA3-256 against `hashlib`, on the same input, checking output equality. Observed measurements and environment are preserved in `docs/verification/sprint4_hash_benchmarks.log`.

A streaming reference-hash run on **1025 MiB** completed with `hashlib`; see `docs/verification/large_file_reference_1025MiB.log`. **This does not satisfy TEST-4**, because the handwritten SHA-256 >1GiB run has not completed. To complete TEST-4, execute `python scripts/large_file_test.py --size-mb 1025 --output big_test.bin --delete` and redirect stdout/stderr to a log. The pure-Python SHA-256 may take a very long time; do not interrupt it if you need to claim the mandatory test passed. Save the final `SHA-256 match with hashlib: True` log.
