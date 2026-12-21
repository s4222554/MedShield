"""Password key derivation helpers used by MedShield authentication."""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def derive_pbkdf2(password: str, salt: bytes, iterations: int = 100_000) -> str:
    """Derive a hexadecimal PBKDF2-HMAC-SHA256 digest for a password."""
    key_derivation = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    password_bytes = password.encode("utf-8")
    derived_key = key_derivation.derive(password_bytes)
    return derived_key.hex()
