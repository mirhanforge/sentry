"""At-rest encryption for sensitive stored values (SSH/WinRM credentials).

Credentials are encrypted with Fernet (AES-128-CBC + HMAC-SHA256, AEAD)
before they touch SQLite. The key comes from, in order of preference:

  1. ``SENTRY_MASTER_KEY`` env var (recommended for deployments) — any
     passphrase works; it is stretched with SHA-256 into a Fernet key.
  2. A generated key file at ``<repo>/data/.master_key`` (chmod 600),
     created once on first use so the app works out of the box.

Values stored before encryption was introduced are passed through
unchanged (legacy plaintext), so existing databases keep working and new
writes are encrypted immediately.
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

_PREFIX = "enc:v1:"
_fernet: Fernet | None = None

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
_KEY_FILE = DATA_DIR / ".master_key"


def _key_from_passphrase(passphrase: str) -> bytes:
    """Stretch an arbitrary passphrase into a URL-safe base64 Fernet key."""
    return base64.urlsafe_b64encode(hashlib.sha256(passphrase.encode()).digest())


def _key_file_value() -> bytes:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not _KEY_FILE.exists():
        _KEY_FILE.write_bytes(Fernet.generate_key())
        try:
            os.chmod(_KEY_FILE, 0o600)
        except OSError:
            pass
    return _KEY_FILE.read_bytes()


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        env_key = os.environ.get("SENTRY_MASTER_KEY", "").strip()
        raw = _key_from_passphrase(env_key) if env_key else _key_file_value()
        _fernet = Fernet(raw)
    return _fernet


def encrypt(plaintext: str) -> str:
    """Return a versioned ciphertext string (empty input passes through)."""
    if not plaintext:
        return plaintext
    return _PREFIX + _get_fernet().encrypt(plaintext.encode()).decode()


def decrypt(stored: str) -> str:
    """Decrypt an ``encrypt()`` value; legacy plaintext passes through."""
    if not stored or not stored.startswith(_PREFIX):
        return stored
    try:
        return _get_fernet().decrypt(stored[len(_PREFIX):].encode()).decode()
    except InvalidToken as exc:
        raise ValueError(
            "stored credential could not be decrypted — SENTRY_MASTER_KEY "
            "changed or the data/.master_key file was lost"
        ) from exc