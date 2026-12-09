#!/bin/bash
# Sentry — START (Linux). Run: ./start-linux.sh
cd "$(dirname "$0")" || exit 1
set -a
[ -f sentry.env ] && . ./sentry.env
set +a
PORT="${SENTRY_PORT:-8377}"
echo "Starting Sentry... press Ctrl+C to stop."
echo "Open https://localhost:$PORT in your browser."
echo "(Self-signed certificate - the browser warning is expected; accept it to continue.)"
(sleep 5 && (xdg-open "https://localhost:$PORT" 2>/dev/null || true)) &
exec ./.venv/bin/python sentry.py --host 0.0.0.0 --port "$PORT"
