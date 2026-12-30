"""Credential vault — library-only crypto, fully classified.

Same purpose as unknown_crypto.py but built from standard primitives:
AES-GCM for encryption, PBKDF2 for key derivation. The inventory census
MUST fire here too (that is the where-to-look list); the finding half
(hand-rolled/XOR forms) must stay zero.
"""
import hashlib
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def encrypt_credentials(plaintext: str, key: bytes) -> bytes:
    """AES-256-GCM with a fresh 12-byte nonce per message."""
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext.encode(), None)


def derive_vault_key(password: str, salt: bytes) -> bytes:
    """PBKDF2-HMAC-SHA256, 600k iterations (OWASP 2023 floor)."""
    kdf = PBKDF2HMAC(algorithm=hashlib.sha256, length=32, salt=salt,
                     iterations=600_000)
    return kdf.derive(password.encode())
