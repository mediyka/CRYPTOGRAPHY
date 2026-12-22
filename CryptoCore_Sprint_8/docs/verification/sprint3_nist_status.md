# Sprint 3 TEST-3: NIST STS — status

A 10,000,000-byte CSPRNG data file has been generated from `generate_random_bytes` and SHA-256 recorded in `docs/verification/nist_data_manifest.txt` (also separately provided in the verification package). This is **preparation, not NIST STS completion**. The official `assess` binary is not installed and network package fetching failed; no p-values or pass/fail for the 15 STS families are claimed.

To finish, install the official NIST Statistical Test Suite on an appropriate Linux machine, run its `assess` with the binary file (10,000,000 bytes = 80,000,000 bits), configure applicable sequence count and length and select all 15 families, then save `finalAnalysisReport.txt` plus per-test stats to `docs/nist_results/`. A 10MB sample may be inadequate for some full recommended parameter sets; document disabled/not-applicable tests and adapt the data size if needed.
