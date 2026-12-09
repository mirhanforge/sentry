"""Demo TLS server for testing Sentry's TLS probes — 127.0.0.1:8443.

Generates a throwaway self-signed cert (CN=sentry-demo) on first run and
serves this directory over HTTPS. cert.pem/key.pem are gitignored: never
commit private keys, even demo ones. Delete them to force regeneration.
"""
import http.server
import os
import ssl
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
CERT = HERE / "cert.pem"
KEY = HERE / "key.pem"
PORT = 8443


def ensure_cert() -> None:
    """Throwaway self-signed cert; same openssl pattern as sentry.py."""
    if CERT.exists() and KEY.exists():
        return
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
           "-days", "365", "-keyout", str(KEY), "-out", str(CERT),
           "-subj", "/CN=sentry-demo",
           "-addext", "subjectAltName=DNS:sentry-demo,DNS:localhost,IP:127.0.0.1"]
    subprocess.run(cmd, check=True, capture_output=True, timeout=120)
    os.chmod(KEY, 0o600)
    print(f"generated throwaway self-signed demo cert: {CERT} (365 days)")


def main() -> None:
    ensure_cert()
    os.chdir(HERE)  # serve the demo dir, whatever the launch CWD is
    srv = http.server.HTTPServer(("127.0.0.1", PORT),
                                 http.server.SimpleHTTPRequestHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()