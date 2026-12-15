"""Operating-system cryptographically secure random number generation."""
import os


def generate_random_bytes(num_bytes: int) -> bytes:
    """Return num_bytes from os.urandom; reject negative or invalid sizes."""
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int) or num_bytes < 0:
        raise ValueError("num_bytes must be a non-negative integer")
    try:
        return os.urandom(num_bytes)
    except OSError as exc:
        raise RuntimeError(f"Secure random number generation failed: {exc}") from exc
