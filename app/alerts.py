"""Failure-alert engine.

Watches the live monitor's transitions and notifies on component failure:
  * host: SSH monitoring link up / down (unreachable, no credential)
  * reboot: uptime counter reset between consecutive samples
  * docker: daemon up / down per host
  * containers: per-container state transitions (running -> exited/restarting/
    dead/paused and back)

Semantics:
  * First sighting of a component seeds its state silently — a restart never
    re-alerts for conditions already recorded, and pre-existing containers
    (deliberately stopped ones) do not fire.
  * Every transition into a failed state notifies; recovery back to ok also
    notifies (with the downtime duration).
  * While a failure persists, a repeat reminder fires every repeat_hours
    (configurable) so a long outage does not go unnoticed.
  * Alerts persist in the `alerts` table (30d retention) with delivery status;
    dedupe state lives in `alert_state`.
"""
from __future__ import annotations

import asyncio
import logging
import time

log = logging.getLogger("sentry.alerts")

HOST = "host"
DOCKER = "docker"
RETENTION_SEC = 30 * 24 * 3600


def ct_component(name: str) -> str:
    return f"ct:{name}"


def is_failed(state: str) -> bool:
    return state == "down" or state.startswith("fail:")


def fmt_dur(sec: float) -> str:
    sec = max(0, int(sec))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    return f"{m}m"


class AlertManager:
    def __init__(self, db, notifier):
        self.db = db
        self.notifier = notifier

    # -- startup ----------------------------------------------------------

    def seed(self) -> None:
        """Persist alert state for every system from its current DB status so
        a Sentry restart does not re-alert conditions that predate it."""
        for s in self.db.list_systems():
            status = s.get("status") or "unknown"
            if status == "disabled":
                continue
            state = "down" if status in ("unreachable", "no-credential") else "ok"
            if not self.db.get_alert_state(s["id"], HOST):
                self.db.set_alert_state(s["id"], HOST, state, status,
                                        time.time(), 0.0)

    async def startup_digest(self) -> None:
        """One Telegram summary of everything already failing (silent if all
        healthy — avoids spam on every restart)."""
        downs = [st for st in self.db.list_alert_states() if is_failed(st["state"])]
        if not downs:
            return
        names = []
        for st in downs:
            sysrow = self.db.get_system(st["system_id"])
            label = sysrow["name"] if sysrow else st["system_id"]
            comp = st["component"]
            if comp == HOST:
                names.append(f"{label} (host unreachable)")
            elif comp == DOCKER:
                names.append(f"{label} (docker daemon)")
            else:
                names.append(f"{label} (container {comp[3:]})")
        msg = ("🚨 Sentry watchtower online — currently failing:\n• "
               + "\n• ".join(sorted(set(names))))
        aid = self.db.insert_alert(time.time(), "", "Sentry", "digest",
                                   "digest", "warn", msg)
        ok, err = await self._deliver(msg)
        self.db.mark_alert_notified(aid, 1 if ok else 0, err)

    # -- evaluation entry points (called from the monitor loop) ------------

    async def host_status(self, system_id: str, status: str) -> None:
        name = self._name(system_id)
        if status == "disabled":
            self.db.delete_alert_state(system_id, HOST)
            return
        new = "down" if status in ("unreachable", "no-credential") else "ok"
        await self._evaluate(system_id, name, HOST, new, detail=status)

    async def reboot(self, system_id: str, name: str, uptime_sec: float) -> None:
        msg = (f"⚠️ Sentry: {name} rebooted — uptime reset "
               f"(now {fmt_dur(uptime_sec)})")
        await self._event(system_id, name, "reboot", "warn", msg)

    async def docker_sample(self, system_id: str, name: str, dk: dict) -> None:
        daemon = dk.get("daemon") or ""
        if daemon == "up":
            state, detail = "ok", dk.get("version", "")
        elif daemon == "down":
            state, detail = "down", (dk.get("error") or "")[:160]
        else:  # absent / noperm — informational states, no failure reminders
            state, detail = daemon, (dk.get("error") or "")[:160]
        await self._evaluate(system_id, name, DOCKER, state, detail=detail)
        keep = []
        for c in dk.get("containers") or []:
            cname = c.get("name") or "?"
            cstate = c.get("state") or "unknown"
            new = "ok" if cstate == "running" else f"fail:{cstate}"
            comp = ct_component(cname)
            keep.append(comp)
            await self._evaluate(system_id, name, comp, new,
                                 detail=(c.get("status") or "")[:160])
        if daemon == "up":
            # containers removed from the host must not linger as failing
            self.db.delete_stale_ct_states(system_id, keep)

    # -- core ---------------------------------------------------------------

    async def _evaluate(self, system_id: str, name: str, component: str,
                        new_state: str, detail: str = "") -> None:
        now = time.time()
        st = self.db.get_alert_state(system_id, component)
        if st is None:
            # first sighting: seed silently — EXCEPT a first-seen failure on a
            # host/docker component, which notifies immediately (a system
            # registered while already down must not wait for the repeat cycle)
            self.db.set_alert_state(system_id, component, new_state, detail, now, 0.0)
            if is_failed(new_state) and not component.startswith("ct:"):
                msg = self._message(name, component, "unknown", new_state, detail)
                await self._fire(system_id, name, component, new_state, detail,
                                 since=now, message=msg)
            return
        old = st["state"]
        if old == new_state:
            if is_failed(new_state):
                ref = st["last_notified"] or st["since"] or 0.0
                repeat_h = self.notifier.config().get("repeat_hours", 6.0)
                if now - ref >= repeat_h * 3600:
                    msg = self._message(name, component, old, new_state, detail,
                                        repeat=True,
                                        down_for=fmt_dur(now - (st["since"] or now)))
                    await self._fire(system_id, name, component, new_state, detail,
                                     since=st["since"] or now, message=msg)
            return
        # transition
        since = st["since"] or now
        if new_state == "ok" and old != "ok":
            msg = self._message(name, component, old, new_state, detail,
                                down_for=fmt_dur(now - since))
            await self._fire(system_id, name, component, new_state, detail,
                             since=now, message=msg)
        elif is_failed(new_state):
            msg = self._message(name, component, old, new_state, detail)
            await self._fire(system_id, name, component, new_state, detail,
                             since=now, message=msg)
        else:
            # e.g. docker ok -> absent/noperm: informational state change
            msg = self._message(name, component, old, new_state, detail)
            await self._fire(system_id, name, component, new_state, detail,
                             since=now, message=msg, kind="change",
                             severity="info")

    async def _fire(self, system_id: str, name: str, component: str,
                    state: str, detail: str, since: float, message: str,
                    kind: str | None = None,
                    severity: str | None = None) -> None:
        if kind is None:
            kind = "up" if state == "ok" else (
                "container" if component.startswith("ct:") else "down")
        if severity is None:
            severity = "info" if state == "ok" else (
                "crit" if component == HOST else "warn")
        aid = self.db.insert_alert(time.time(), system_id, name, component,
                                   kind, severity, message)
        ok, err = await self._deliver(message)
        self.db.mark_alert_notified(aid, 1 if ok else 0, err)
        self.db.set_alert_state(system_id, component, state, detail, since,
                                time.time())
        # keep the alert log bounded
        self.db.purge_alerts(RETENTION_SEC)

    async def _event(self, system_id: str, name: str, kind: str,
                     severity: str, message: str) -> None:
        """Stateless event (reboots) — logged + notified, no dedupe state."""
        aid = self.db.insert_alert(time.time(), system_id, name, kind, kind,
                                   severity, message)
        ok, err = await self._deliver(message)
        self.db.mark_alert_notified(aid, 1 if ok else 0, err)
        self.db.purge_alerts(RETENTION_SEC)

    async def _deliver(self, message: str) -> tuple[bool, str]:
        try:
            ok, err = await asyncio.to_thread(self.notifier.send, message)
        except Exception as exc:  # noqa: BLE001
            log.exception("alert delivery crashed")
            return False, f"{type(exc).__name__}: {exc}"
        if not ok:
            log.warning("alert delivery failed: %s | message: %.120s", err, message)
        return ok, err

    def _name(self, system_id: str) -> str:
        sysrow = self.db.get_system(system_id)
        return sysrow["name"] if sysrow else system_id

    @staticmethod
    def _message(name: str, component: str, old: str, new: str, detail: str,
                 repeat: bool = False, down_for: str = "") -> str:
        if repeat:
            base = AlertManager._message(name, component, old, new, detail)
            return f"⏰ STILL: {base} (down for {down_for})"
        if component == HOST:
            if new == "down":
                why = "no SSH credential" if detail == "no-credential" else "SSH unreachable"
                return f"🔴 Sentry: host {name} is DOWN — {why}"
            return f"🟢 Sentry: host {name} is back up"
        if component == DOCKER:
            if new == "down":
                extra = f" ({detail})" if detail else ""
                return f"🔴 Sentry: Docker daemon DOWN on {name}{extra}"
            if new == "ok":
                return f"🟢 Sentry: Docker daemon back up on {name}"
            return f"🟡 Sentry: Docker on {name} is now '{new}'{f' ({detail})' if detail else ''}"
        cname = component[3:]
        if new.startswith("fail:"):
            extra = f" — {detail}" if detail else ""
            return f"🔴 Sentry: container '{cname}' on {name} is {new[5:]}{extra}"
        return f"🟢 Sentry: container '{cname}' on {name} is running again"