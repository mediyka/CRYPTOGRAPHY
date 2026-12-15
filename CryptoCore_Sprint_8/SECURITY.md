# SECURITY

This is an **educational cryptography project and is NOT production-audited**. Do not rely on it for protecting valuable secrets. Report a suspected vulnerability through a private channel to the repository maintainer when a public remote is established; do not disclose real keys, passwords, or sensitive samples in public bug reports.

- Prefer high-level vetted AEAD libraries for production encryption.
- ECB is for demonstrations only; CBC/CFB/OFB/CTR without a separate MAC are malleable.
- Never reuse an AES-GCM nonce with the same key; the CLI draws a random 96-bit nonce for every encryption.
- Only compare tags using a constant-time comparison. GHASH and SHA are **Python reference implementations** and not constant-time or side-channel-audited.
- Password values on command lines may be exposed to shell history or process listings. Use `--password-file` or `--password-env` instead; environmental sources also have potential exposure.
- Python `bytes` objects cannot be reliably zeroized. Sensitive buffers can persist in memory.
- AES uses a vetted block primitive; crypto mode logic is educational and may contain errors despite tests.
- A GCM/ETM authentication failure must not emit plaintext or create/replace the output target.
- Large file authenticated decryption requires seekable input and performs two passes. Do not modify the source file during these passes.
