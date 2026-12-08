#!/usr/bin/env bash
# One-shot setup for CrossBench on Linux (native install, no Docker needed).
# Usage:  ./setup.sh
# Then:   ./start.sh   (or run "npm start")
set -euo pipefail
cd "$(dirname "$0")"

echo "== CrossBench v1.0.0 setup =="

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 22.5+ is required. Install it first, e.g.:"
  echo "  curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt install -y nodejs"
  exit 1
fi

NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
NODE_MINOR=$(node -p 'process.versions.node.split(".")[1]')
if [ "$NODE_MAJOR" -lt 22 ] || { [ "$NODE_MAJOR" -eq 22 ] && [ "$NODE_MINOR" -lt 5 ]; }; then
  echo "Node.js $(node -v) is too old - CrossBench needs 22.5+ (built-in SQLite)."
  echo "Install Node 22: curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt install -y nodejs"
  exit 1
fi

echo "-- Installing dependencies..."
npm install --no-audit --no-fund

echo "-- Building the web UI..."
npm --prefix client run build

mkdir -p server/data

# network Map tab needs these (nmap optional: the app falls back to ARP + ping)
command -v ip   >/dev/null 2>&1 || echo "NOTE: 'ip' (iproute2) missing - the Map tab needs it:  sudo apt install -y iproute2 iputils-ping"
command -v ping >/dev/null 2>&1 || echo "NOTE: 'ping' missing - the Map tab needs it:            sudo apt install -y iputils-ping"
command -v nmap >/dev/null 2>&1 || echo "NOTE: nmap not installed (optional - auto-installs on a scan source with root/sudo):  sudo apt install -y nmap"

cat > .env <<EOF
CB_PORT=4000
CB_HOST=0.0.0.0
CB_DATA_DIR=./server/data
EOF

echo
echo "Done. Start the app with:  ./start.sh"
echo "Then open  http://<this-machine-ip>:4000  from your PC or phone on the home network."
echo "No login yet - keep it on your LAN, or put it behind a reverse proxy to expose it."
