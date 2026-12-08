#!/usr/bin/env bash
# Optional: install CrossBench as a systemd service so it starts on boot and
# runs headless on your Linux box. Run with sudo:  sudo ./install-service.sh
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
APP_USER="${SUDO_USER:-$USER}"

cat > /etc/systemd/system/crossbench.service <<EOF
[Unit]
Description=CrossBench homelab benchmark hub
After=network.target

[Service]
Type=simple
User=$APP_USER
WorkingDirectory=$DIR
ExecStart=/usr/bin/env node server/index.js
EnvironmentFile=$DIR/.env
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now crossbench
echo "Service installed. Status: systemctl status crossbench"
echo "App: http://<this-machine-ip>:4000"
