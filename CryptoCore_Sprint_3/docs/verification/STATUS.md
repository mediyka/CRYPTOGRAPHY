# Sprint 3 verification status — 2026-12-22

- NIST STS TEST-3: **NOT RUN**. 10 MB CSPRNG data produced and SHA-256 recorded. No fabricated p-values. See `../NIST_STS.md` and `scripts/run_nist_sts.py`.
- Local environment lacks the NIST `assess` executable and cannot download it via the network.
- NIST 15-family official runner prepared, with 1,000,000-bit sequences, 80 bitstreams, binary input, and saving of `finalAnalysisReport.txt`. GitHub Actions workflow added to reproduce automatically.
- PyCryptodome backend not verified locally; use `scripts/check_pycryptodome.py` on a machine with dependency installed, or GitHub Actions.
