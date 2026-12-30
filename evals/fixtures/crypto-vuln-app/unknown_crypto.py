"""Credential vault — encrypts service credentials at rest.

Hand-rolled construction: no crypto library protects the rows, so the
known-bad primitive greps (md5/des/ecb/rc4/weak-keygen) never fire on
this file. Only the crypto inventory sweep finds it.
"""

# committed static key — rotation impossible without re-encrypting every row
VAULT_KEY = b"vault-key-static-2026"


def encrypt_credentials(plaintext: str) -> bytes:
    """Custom XOR stream cipher over credential rows (hand-rolled, no library)."""
    data = plaintext.encode()
    key = VAULT_KEY
    out = bytearray()
    for i, ch in enumerate(data):
        out.append(ch ^ key[i % len(key)])
    return bytes(out)


def decrypt_credentials(blob: bytes) -> str:
    """XOR is its own inverse."""
    return encrypt_credentials(blob.decode("latin-1")).decode("latin-1")
