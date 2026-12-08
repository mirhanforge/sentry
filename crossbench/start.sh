#!/usr/bin/env bash
# Start CrossBench (loads .env if present).
cd "$(dirname "$0")"
if [ -f .env ]; then
  set -a; . ./.env; set +a
fi
exec node server/index.js
