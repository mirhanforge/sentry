"""Telegram notifier for Sentry failure alerts.

Config lives in data/notify.json (chmod 600, gitignored via data/):
    {"enabled": true, "repeat_hours": 6,
     "telegram": {"bot_token": "...", "chat_id": "..."}}

Stdlib only (urllib) — no new dependencies.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import urllib.request
from pathlib import Path

log = logging.getLogger("sentry.notify")

DEFAULTS = {
    "enabled": True,
    "repeat_hours": 6.0,
    "telegram": {"bot_token": "", "chat_id": ""},
}


def _copy_cfg(cfg: dict) -> dict:
    return json.loads(json.dumps(cfg))


class Notifier:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._cfg = self._load()

    # -- config ----------------------------------------------------------

    def _load(self) -> dict:
        cfg = _copy_cfg(DEFAULTS)
        if self.path.exists():
            try:
                stored = json.loads(self.path.read_text())
                cfg["enabled"] = bool(stored.get("enabled", cfg["enabled"]))
                cfg["repeat_hours"] = float(stored.get("repeat_hours", cfg["repeat_hours"]))
                tg = stored.get("telegram") or {}
                cfg["telegram"]["bot_token"] = str(tg.get("bot_token") or "")
                cfg["telegram"]["chat_id"] = str(tg.get("chat_id") or "")
            except (ValueError, OSError, TypeError) as exc:
                log.warning("notify config unreadable (%s) — defaults in use", exc)
        else:
            self._write(cfg)
        return cfg

    def _write(self, cfg: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, indent=2))
        try:
            os.chmod(tmp, 0o600)  # token never sits world-readable, even briefly
        except OSError:
            pass
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def config(self) -> dict:
        """Public config view — NEVER exposes the bot token."""
        with self._lock:
            tg = self._cfg["telegram"]
            return {
                "enabled": self._cfg["enabled"],
                "repeat_hours": self._cfg["repeat_hours"],
                "telegram_set": bool(tg["bot_token"] and tg["chat_id"]),
                "chat_id": tg["chat_id"],
            }

    def update(self, enabled=None, repeat_hours=None,
               bot_token=None, chat_id=None) -> dict:
        with self._lock:
            if enabled is not None:
                self._cfg["enabled"] = bool(enabled)
            if repeat_hours is not None:
                self._cfg["repeat_hours"] = max(0.25, min(float(repeat_hours), 168.0))
            if bot_token:
                self._cfg["telegram"]["bot_token"] = str(bot_token).strip()
            if chat_id:
                self._cfg["telegram"]["chat_id"] = str(chat_id).strip()
            self._write(self._cfg)
        return self.config()  # outside the lock — config() re-acquires it

    # -- send -------------------------------------------------------------

    def send(self, text: str) -> tuple[bool, str]:
        """Send one Telegram message. Returns (ok, error_message)."""
        with self._lock:
            cfg = _copy_cfg(self._cfg)
        if not cfg["enabled"]:
            return False, "alerts disabled"
        token = cfg["telegram"]["bot_token"]
        chat = cfg["telegram"]["chat_id"]
        if not token or not chat:
            return False, "no bot token / chat id configured"
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        body = json.dumps({"chat_id": chat, "text": text[:4000],
                           "disable_web_page_preview": True}).encode()
        req = urllib.request.Request(url, data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            if data.get("ok"):
                return True, ""
            return False, str(data.get("description") or "telegram API error")
        except Exception as exc:  # noqa: BLE001 — any network issue is reportable
            return False, f"{type(exc).__name__}: {exc}"