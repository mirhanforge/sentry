"""User access: password hashing, signed session cookies, user CRUD helpers.

Stdlib-only. Passwords: PBKDF2-HMAC-SHA256, 200k iterations, per-user salt.
Sessions: stateless signed cookie — payload is base64url JSON
{"u": username, "r": role, "exp": epoch}, signed with HMAC-SHA256 using a
server secret generated once into data/secret.key (0600).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from pathlib import Path

log = logging.getLogger("sentry.auth")

SESSION_COOKIE = "sentry_session"
SESSION_TTL = 7 * 24 * 3600        # 7 days
PBKDF2_ITERATIONS = 200_000

# Paths that never require a session (everything else does).
AUTH_EXEMPT_EXACT = {"/login", "/logout", "/favicon.ico", "/api/health"}
AUTH_EXEMPT_PREFIX = ("/vendor/",)
AUTH_EXEMPT_FILES = {"/app.js", "/style.css"}


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                             bytes.fromhex(salt), PBKDF2_ITERATIONS)
    return f"pbkdf2${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt, digest = stored.split("$")
        if algo != "pbkdf2":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                 bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), digest)
    except (ValueError, AttributeError):
        return False


def load_signing_key(data_dir: Path) -> bytes:
    """Server secret for session signing — generated once, kept 0600."""
    path = Path(data_dir) / "secret.key"
    if path.exists():
        existing = path.read_bytes()
        if existing:
            return existing
    fresh = secrets.token_bytes(32)
    path.write_bytes(fresh)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return fresh


def make_session(username: str, role: str, secret: bytes,
                 ttl: int = SESSION_TTL) -> str:
    payload = json.dumps({"u": username, "r": role,
                          "exp": time.time() + ttl},
                         separators=(",", ":")).encode()
    sig = hmac.new(secret, payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(payload).decode().rstrip("=") + "." + \
        base64.urlsafe_b64encode(sig).decode().rstrip("=")


def read_session(token: str | None, secret: bytes) -> dict | None:
    """Valid session payload or None (bad signature / expired / malformed)."""
    if not token or "." not in token:
        return None
    body_b64, _, sig_b64 = token.rpartition(".")
    try:
        body = base64.urlsafe_b64decode(body_b64 + "==")
        sig = base64.urlsafe_b64decode(sig_b64 + "==")
        if not hmac.compare_digest(hmac.new(secret, body, hashlib.sha256).digest(), sig):
            return None
        payload = json.loads(body)
        if not payload.get("u") or payload.get("exp", 0) < time.time():
            return None
        return payload
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def ensure_first_user(db, admin_password_env: str = "") -> str | None:
    """Bootstrap: no users yet -> create the first admin.

    Password comes from SENTRY_ADMIN_PASSWORD when set, otherwise a random
    one is generated and returned once (caller logs it). Returns the username
    or None when users already exist.
    """
    users = db.users_list()
    if users:
        return None
    if admin_password_env and len(admin_password_env) >= 8:
        pw, must_change = admin_password_env, 0
    else:
        # Owner-set default (2026-12-08): admin/admin, password change
        # forced on first use (must_change).
        pw, must_change = "admin", 1
    db.user_add("admin", hash_password(pw), "admin", must_change)
    if must_change:
        log.warning("BOOTSTRAP: first user 'admin' created with default "
                    "credentials (admin/admin) — password change is forced "
                    "after first login")
    else:
        log.warning("BOOTSTRAP: first user 'admin' created from "
                    "SENTRY_ADMIN_PASSWORD — change the password if you wish")
    return "admin"