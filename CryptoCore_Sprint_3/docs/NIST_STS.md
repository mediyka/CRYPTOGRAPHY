# Sprint 3 TEST-3 — official NIST SP 800-22 STS

**Status (2026-12-22): NOT EXECUTED.** The official NIST `assess` software cannot be downloaded into this isolated environment. No official p-values, final report, or 15/15 pass assertion is provided.

The 10,000,000-byte `nist_test_data.bin` was generated using `cryptocore.csprng.generate_random_bytes` and is in the separately supplied verification-data ZIP. Its SHA-256 is `a370da6921c82ed6b30d20f768770d744727329dd939a7ec25a96a90b5789323` (file dated Dec 17). You may reuse it or generate a new file from within this sprint.

## Setup — Ubuntu / WSL (Windows)

Official NIST distribution: https://csrc.nist.gov/projects/random-bit-generation/documentation-and-software ; download the STS ZIP and build the `assess` executable following its instructions.

Alternatively, this GitHub mirror contains the NIST source and documented Linux build procedure: https://github.com/terrillmoore/NIST-Statistical-Test-Suite

```bash
sudo apt update && sudo apt install -y git build-essential python3
git clone https://github.com/terrillmoore/NIST-Statistical-Test-Suite.git
cd NIST-Statistical-Test-Suite
bash setup.sh
cd sts && make
cd ../..
```

Assuming both `CryptoCore_Sprint_3/` and `NIST-Statistical-Test-Suite/` are next to one another:

```bash
cd CryptoCore_Sprint_3
python3 scripts/run_nist_sts.py --sts-dir ../NIST-Statistical-Test-Suite/sts --data nist_test_data.bin --result-dir docs/verification/nist_sts_official
```

The runner creates `nist_test_data.bin` itself if absent. Input: **10,000,000 bytes = 80,000,000 bits**. Configuration: **80 bitstreams, each 1,000,000 bits; binary input; all 15 families; default test parameters**. Results are saved as `docs/verification/nist_sts_official/{console.log,run_parameters.txt,finalAnalysisReport.txt,family_presence.txt}`. The official report is the only evidence for p-values, proportions, and pass/fail. Some test families, notably Random Excursions, have applicability requirements and may not produce the same count of valid samples; report this accurately. Passing SP 800-22 alone is **not proof** that an RNG is cryptographically secure.

### Manual equivalent

```bash
cd NIST-Statistical-Test-Suite/sts
./assess 1000000
```

Answers at prompts: `0` (file), absolute path to the data file, `1` (all tests), `0` (default parameters), `80` (streams), `1` (binary input). Collect `experiments/AlgorithmTesting/finalAnalysisReport.txt`.
