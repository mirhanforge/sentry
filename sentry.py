#!/usr/bin/env python3
"""Sentry launcher: python sentry.py [--host 0.0.0.0] [--port 8377]

Serves HTTPS. Certificate resolution order:
  1. SENTRY_SSL_CERT / SENTRY_SSL_KEY env overrides (real certs),
  2. data/ssl/cert.pem + data/ssl/key.pem if present,
  3. otherwise generate a self-signed cert (openssl, 10-year validity, SANs
     for this machine's hostname + localhost; SENTRY_TLS_CN overrides the CN)
     and store it in data/ssl/.
If generation fails, Sentry falls back to plain HTTP with a warning.
"""
import argparse
import os
import socket
import subprocess
from pathlib import Path

import uvicorn

DATA_DIR = Path(__file__).resolve().parent / "data"


def ensure_tls():
    """(cert_path, key_path) or (None, None) for plain HTTP."""
    env_cert = os.environ.get("SENTRY_SSL_CERT", "")
    env_key = os.environ.get("SENTRY_SSL_KEY", "")
    if env_cert and env_key and Path(env_cert).exists() and Path(env_key).exists():
        return env_cert, env_key
    cert = DATA_DIR / "ssl" / "cert.pem"
    key = DATA_DIR / "ssl" / "key.pem"
    if cert.exists() and key.exists():
        return str(cert), str(key)
    cert.parent.mkdir(parents=True, exist_ok=True)
    cn = os.environ.get("SENTRY_TLS_CN", "") or socket.gethostname()
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
           "-days", "3650", "-keyout", str(key), "-out", str(cert),
           "-subj", f"/CN={cn}",
           "-addext", f"subjectAltName=DNS:{cn},DNS:localhost,IP:127.0.0.1"]
    try:
        subprocess.run(cmd, check=True, capture_output=True, timeout=120)
        os.chmod(key, 0o600)
        print(f"🔒 generated self-signed TLS certificate: {cert}")
        return str(cert), str(key)
    except Exception as exc:  # noqa: BLE001
        print(f"⚠  TLS certificate generation failed ({exc}) — serving plain HTTP")
        return None, None


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentry web vulnerability scanner")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default 127.0.0.1; use 0.0.0.0 to expose)")
    parser.add_argument("--port", type=int, default=8377)
    parser.add_argument("--reload", action="store_true", help="dev auto-reload")
    args = parser.parse_args()
    cert, key = ensure_tls()
    scheme = "https" if cert else "http"
    print(f"🛡  Sentry UI  ->  {scheme}://{args.host}:{args.port}")
    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=args.reload,
                ssl_certfile=cert, ssl_keyfile=key)


if __name__ == "__main__":
    main()