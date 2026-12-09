"""Write sentry.env from installer variables (Windows flow).

Reads STT_PASS (credential-encryption passphrase, optional) and
STT_PORT from the environment and writes sentry.env in the standard KEY-value
format. Avoids batch quoting problems with special characters.
"""
import os
import sys

pw = os.environ.get("STT_PASS", "").strip()
port = os.environ.get("STT_PORT", "").strip() or "8377"
if not port.isdigit():
    port = "8377"

lines = []
if pw:
    lines.append("SENTRY_MASTER_KEY" + chr(61) + pw)
lines.append("SENTRY_PORT" + chr(61) + port)

with open("sentry.env", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("sentry.env written.")
