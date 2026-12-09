#!/bin/bash
# ============================================================
#  Sentry — INSTALL (Linux). Run in a terminal:
#      ./install-linux.sh      (or: bash install-linux.sh)
#  In a file manager you can usually right-click the file and
#  choose "Open in Terminal" / "Run in Terminal".
# ============================================================
cd "$(dirname "$0")" || exit 1
echo ""
echo "  ==============================================="
echo "   Sentry - setup (Linux)"
echo "  ==============================================="
echo ""

have() { command -v "$1" >/dev/null 2>&1; }

# ---------- 1. make sure Python 3.12+ exists ----------
PY=""
for c in python3.14 python3.13 python3.12 python3; do
  if have $c; then
    V=$($c -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null)
    M=${V%%.*}; N=${V##*.}
    if [ "$M" -ge 3 ] && [ "$N" -ge 12 ]; then PY=$c; break; fi
  fi
done
if [ -z "$PY" ]; then
  echo "Python 3.12 or newer is needed but was not found."
  if have apt-get; then
    echo "Install it with:"
    echo "    sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
  elif have pacman; then
    echo "Install it with:"
    echo "    sudo pacman -Syu python"
  else
    echo "Install Python from your package manager, then run this again."
  fi
  read -r -p "Press Enter to close..."; exit 1
fi
echo "Using Python: $($PY --version)"
echo ""

# ---------- 2. create the environment ----------
if [ ! -d .venv ]; then
  echo "Creating your private Python environment (first run only)..."
  VENV_ERR="$(mktemp)"
  if ! $PY -m venv .venv 2>"$VENV_ERR"; then
    echo "Could not create the environment. This usually means the"
    echo "'venv' package is missing. Fix it with:"
    if have apt-get; then
      echo "    sudo apt install -y python3-venv"
    elif have pacman; then
      echo "    (Arch: venv ships with python; re-run sudo pacman -Syu python)"
    fi
    head -3 "$VENV_ERR" 2>/dev/null
    rm -f "$VENV_ERR"
    read -r -p "Press Enter to close..."; exit 1
  fi
  rm -f "$VENV_ERR"
fi
echo "Installing required components (a few minutes, needs internet)..."
./.venv/bin/pip install -q --upgrade pip
./.venv/bin/pip install -q -r requirements.txt || {
  echo "Download failed - check your internet connection and run again."; read -r; exit 1; }
echo "Done."
echo ""

# ---------- 3. ask for settings ----------
if [ -f sentry.env ]; then
  echo "You already have settings (sentry.env). Keeping them."
  echo "To change later: open sentry.env in a text editor, or delete"
  echo "it and run this installer again."
else
  echo "A few quick questions:"
  echo ""
  echo "1) Passphrase to encrypt stored SSH/WinRM credentials."
  echo "   Recommended. Leave blank to let Sentry generate a key file"
  echo "   (data/.master_key) instead - back that file up if you do."
  echo "   (Avoid spaces and # characters.)"
  KEY1=""
  while true; do
    printf "   Passphrase (hidden, blank = auto): "
    read -rs KEY1; echo ""
    if [ -z "$KEY1" ]; then break; fi
    printf "   Type it again to confirm: "
    read -rs KEY2; echo ""
    if [ "$KEY1" = "$KEY2" ]; then break; fi
    echo "   Passphrases did not match - try again."
  done
  printf "2) Port for the web UI (Enter = 8377): "
  read -r PORT
  case "$PORT" in ''|*[!0-9]*) PORT=8377;; esac
  echo "3) Who should be able to reach the web UI?"
  echo "   1) This machine only (recommended, default)"
  echo "   2) The whole local network (0.0.0.0)"
  printf "   Choice (Enter = 1): "
  read -r BIND
  case "$BIND" in
    2) HOST=0.0.0.0 ;;
    *) HOST=127.0.0.1 ;;
  esac
  {
    echo "# Sentry settings (created by installer $(date +%F))"
    if [ -n "$KEY1" ]; then echo "SENTRY_MASTER_KEY=$KEY1"; fi
    echo "SENTRY_PORT=$PORT"
    echo "SENTRY_HOST=$HOST"
  } > sentry.env
  chmod 600 sentry.env
  echo ""
  echo "Settings saved (and kept private)."
fi

# read back the port + bind address for the launcher/service
PORT=$(grep -E '^SENTRY_PORT=' sentry.env 2>/dev/null | cut -d= -f2)
[ -z "$PORT" ] && PORT=8377
HOST=$(grep -E '^SENTRY_HOST=' sentry.env 2>/dev/null | cut -d= -f2)
case "$HOST" in ''|*[!0-9a-fA-F.:]*) HOST=127.0.0.1 ;; esac

# ---------- 4. optional systemd user service ----------
echo ""
printf "Install a systemd user service (auto-start at login)? [y/N]: "
read -r SVC
case "$SVC" in
  [yY]*)
    mkdir -p "$HOME/.config/systemd/user"
    cat > "$HOME/.config/systemd/user/sentry.service" <<EOF
[Unit]
Description=Sentry - vulnerability scanner + fleet monitoring (port $PORT)
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$(pwd)
EnvironmentFile=$(pwd)/sentry.env
ExecStart=$(pwd)/.venv/bin/python sentry.py --host $HOST --port $PORT
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    if systemctl --user enable --now sentry.service; then
      echo "Service installed and started."
      echo "For headless boots (start without logging in): loginctl enable-linger $USER"
      echo "Logs: journalctl --user -u sentry.service -f"
    else
      echo "Could not enable the service - use ./start-linux.sh instead."
    fi
    ;;
  *)
    echo "No service - start Sentry any time with ./start-linux.sh"
    ;;
esac

echo ""
echo "  ==============================================="
echo "   Setup complete!"
echo "  ==============================================="
echo ""
printf "Start Sentry now? [Y/n]: "
read -r GO
case "$GO" in
  [nN]*) echo "No problem - run './start-linux.sh' whenever you want." ;;
  *) ./start-linux.sh ;;
esac
