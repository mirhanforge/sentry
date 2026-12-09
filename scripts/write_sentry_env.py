"""Write sentry.env from installer variables (Windows flow).

Reads STT_PASS (credential-encryption passphrase, optional), STT_PORT and
STT_HOST (bind address, default 127.0.0.1) from the environment and writes
sentry.env in the standard KEY-value format. Avoids batch quoting problems
with special characters.
"""
import os
import re
import sys

pw = os.environ.get("STT_PASS", "").strip()
port = os.environ.get("STT_PORT", "").strip() or "8377"
if not port.isdigit():
    port = "8377"
host = os.environ.get("STT_HOST", "").strip() or "127.0.0.1"
if not re.fullmatch(r"[0-9A-Fa-f.:]+", host):
    host = "127.0.0.1"

lines = []
if pw:
    lines.append("SENTRY_MASTER_KEY" + chr(61) + pw)
lines.append("SENTRY_PORT" + chr(61) + port)
lines.append("SENTRY_HOST" + chr(61) + host)

with open("sentry.env", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
if os.name == "posix":
    os.chmod("sentry.env", 0o600)  # may hold the master key (installer flow)
print("sentry.env written.")
