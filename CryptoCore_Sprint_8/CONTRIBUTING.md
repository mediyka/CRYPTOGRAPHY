# CONTRIBUTING

Use Python 3.10+, format code clearly, and provide type annotations/docstrings for every public function. Each new algorithm requires standard known-answer test vectors, round-trip testing, invalid-input tests, and at least one interoperability check with an independently maintained implementation.

Run `python -m pytest -q --cov=cryptocore --cov-branch` before proposing changes and do not weaken existing input validation or AEAD failure semantics. Do not commit keys, passwords, generated test corpora or decrypted private files. Changes that alter ciphertext format, padding, AAD encoding or KDF interpretation must update `README.md`, `docs/API.md` and `docs/TESTING.md`.
