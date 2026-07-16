"""In-memory protection for tester-supplied API keys.

Design goals (per product requirement — the key is NEVER persisted):
  * The plaintext key never touches disk, a database, logs, or the job record.
  * At rest inside the process it lives only as ciphertext, encrypted with an
    ephemeral key that exists for the lifetime of THIS process and is generated
    fresh on every startup. A crash/restart makes any lingering ciphertext
    undecryptable — which is what we want.
  * Plaintext is decrypted only at the moment of use (right before the scan)
    and dropped immediately after.

This is defence-in-depth, not a substitute for HTTPS. Transport encryption
(TLS) is what protects the key on the wire; this protects it in memory.
"""

from __future__ import annotations

from cryptography.fernet import Fernet

# One ephemeral secret per process. Regenerated on every startup; never stored.
_PROCESS_SECRET = Fernet(Fernet.generate_key())


def seal(plaintext: str) -> bytes:
    """Encrypt a secret for in-memory storage."""
    return _PROCESS_SECRET.encrypt(plaintext.encode("utf-8"))


def unseal(token: bytes) -> str:
    """Decrypt at the point of use. Caller must not retain the result."""
    return _PROCESS_SECRET.decrypt(token).decode("utf-8")
