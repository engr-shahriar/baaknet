"""Per-user encryption of saved credentials.

Each user's secrets are sealed with AES-256-GCM under a key derived (HKDF-SHA256) from the portal secret and
that user's id + email, and bound to the credential owner (associated data). No route returns a secret, and
only the owner's own sessions may use one: admins and superadmins cannot list, read or use other users'
credentials. Credentials are not part of portal backups.
"""
from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ...config import config


def _key(owner_id: int, email: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"baaksal-sutra-vault-v1",
                info=f"user:{owner_id}:{email.lower()}".encode()).derive(config.secret_key.encode())


def seal(owner_id: int, email: str, plaintext: str) -> str:
    if not plaintext:
        return ""
    nonce = os.urandom(12)
    ct = AESGCM(_key(owner_id, email)).encrypt(nonce, plaintext.encode(), f"cred:{owner_id}".encode())
    return base64.b64encode(nonce + ct).decode()


def open_(owner_id: int, email: str, sealed: str) -> str:
    if not sealed:
        return ""
    raw = base64.b64decode(sealed)
    return AESGCM(_key(owner_id, email)).decrypt(raw[:12], raw[12:], f"cred:{owner_id}".encode()).decode()
