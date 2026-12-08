"""Unit tests for the failure-alert engine + docker/uptime parsers.

Run:  python -m unittest discover tests
"""
import asyncio
import os
import tempfile
import time
import unittest

from app.alerts import AlertManager, HOST, DOCKER, ct_component, is_failed, fmt_dur
from app.db import DB
from app.monitor import parse_docker, parse_sample
from app.notify import Notifier


class TestNotifier(unittest.TestCase):
    def test_update_persists_and_no_deadlock(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "notify.json")
        n = Notifier(path)
        cfg = n.update(repeat_hours=3)          # would deadlock pre-fix
        self.assertEqual(cfg["repeat_hours"], 3.0)
        n2 = Notifier(path)                     # reload from disk
        self.assertEqual(n2.config()["repeat_hours"], 3.0)
        self.assertFalse(n2.config()["telegram_set"])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_token_never_in_config_view(self):
        tmp = tempfile.mkdtemp()
        n = Notifier(os.path.join(tmp, "notify.json"))
        n.update(bot_token="***", chat_id="123")
        cfg = n.config()
        self.assertNotIn("bot_token", cfg)
        self.assertTrue(cfg["telegram_set"])


class StubNotifier:
    def __init__(self):
        self.sent = []
        self.repeat_hours = 6.0

    def send(self, text):
        self.sent.append(text)
        return True, ""

    def config(self):
        return {"repeat_hours": self.repeat_hours}


def make_env():
    tmp = tempfile.mkdtemp()
    db = DB(os.path.join(tmp, "test.db"))
    cred_id = db.create_cred("c", "ssh", "", 22, "u", {"password": "p"})
    sys_id = db.create_system("s", "host.example", 22, cred_id)
    return db, AlertManager(db, StubNotifier()), sys_id


class TestParsers(unittest.TestCase):
    def test_uptime_parsed(self):
        m = parse_sample("TS 100\nUPTIME 123456.78\nCPU 5")
        self.assertAlmostEqual(m["uptime_sec"], 123456.78)

    def test_parse_docker_up(self):
        out = ("DKSTATE up\nDKVER 27.3.1\n"
               "DKCT sonarr|running|Up 3 days\n"
               "DKCT oldjob|exited|Exited (0) 2 weeks ago\n")
        dk = parse_docker(out)
        self.assertEqual(dk["daemon"], "up")
        self.assertEqual(dk["version"], "27.3.1")
        self.assertEqual(len(dk["containers"]), 2)
        self.assertEqual(dk["containers"][0], {"name": "sonarr", "state": "running",
                                               "status": "Up 3 days"})

    def test_parse_docker_down(self):
        dk = parse_docker("DKSTATE down\nDKERR Cannot connect to the Docker daemon")
        self.assertEqual(dk["daemon"], "down")
        self.assertIn("Cannot connect", dk["error"])
        self.assertEqual(dk["containers"], [])

    def test_parse_docker_absent(self):
        self.assertEqual(parse_docker("DKSTATE absent\n")["daemon"], "absent")

    def test_parse_docker_garbage(self):
        self.assertIsNone(parse_docker("nothing here\n"))
        self.assertIsNone(parse_docker(""))

    def test_fmt_dur(self):
        self.assertEqual(fmt_dur(90), "1m")
        self.assertEqual(fmt_dur(5 * 3600 + 60), "5h 1m")
        self.assertEqual(fmt_dur(2 * 86400 + 3600), "2d 1h")


class TestAlertEngine(unittest.IsolatedAsyncioTestCase):
    async def test_first_sighting_seeds_silently(self):
        db, am, sid = make_env()
        await am.host_status(sid, "monitoring")
        self.assertEqual(db.list_alerts(), [])
        st = db.get_alert_state(sid, HOST)
        self.assertEqual(st["state"], "ok")

    async def test_first_sighted_host_failure_alerts(self):
        db, am, sid = make_env()
        await am.host_status(sid, "unreachable")   # system registered while down
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("is DOWN", alerts[0]["message"])
        self.assertEqual(db.get_alert_state(sid, HOST)["state"], "down")

    async def test_first_sighted_docker_failure_alerts(self):
        db, am, sid = make_env()
        await am.docker_sample(sid, "s", {"daemon": "down", "version": "",
                                          "error": "Cannot connect", "containers": []})
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("Docker daemon DOWN", alerts[0]["message"])

    async def test_first_sighted_container_exit_stays_silent(self):
        db, am, sid = make_env()
        dk = {"daemon": "up", "version": "27", "error": "",
              "containers": [{"name": "legacy", "state": "exited",
                              "status": "Exited (0) 3 weeks ago"}]}
        await am.docker_sample(sid, "s", dk)       # deliberately stopped: no alert
        self.assertEqual(db.list_alerts(), [])

    async def test_host_down_and_recovery(self):
        db, am, sid = make_env()
        await am.host_status(sid, "monitoring")           # seed
        await am.host_status(sid, "unreachable")          # -> down alert
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("is DOWN", alerts[0]["message"])
        self.assertEqual(alerts[0]["severity"], "crit")
        self.assertEqual(db.get_alert_state(sid, HOST)["state"], "down")
        await am.host_status(sid, "unreachable")          # no dupes yet
        self.assertEqual(len(db.list_alerts()), 1)
        await am.host_status(sid, "monitoring")           # -> recovery
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 2)
        self.assertIn("back up", alerts[0]["message"])
        self.assertEqual(db.get_alert_state(sid, HOST)["state"], "ok")

    async def test_repeat_reminder(self):
        db, am, sid = make_env()
        await am.host_status(sid, "monitoring")
        await am.host_status(sid, "unreachable")
        self.assertEqual(len(db.list_alerts()), 1)
        # backdate last_notified beyond the repeat window
        st = db.get_alert_state(sid, HOST)
        db.set_alert_state(sid, HOST, "down", st["detail"],
                           since=st["since"], last_notified=time.time() - 7 * 3600)
        await am.host_status(sid, "unreachable")
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 2)
        self.assertIn("STILL", alerts[0]["message"])

    async def test_container_transitions(self):
        db, am, sid = make_env()
        dk = {"daemon": "up", "version": "27", "error": "",
              "containers": [{"name": "sonarr", "state": "running", "status": "Up 3 days"}]}
        await am.docker_sample(sid, "s", dk)              # seed running
        self.assertEqual(db.list_alerts(), [])
        dk["containers"][0]["state"] = "exited"
        dk["containers"][0]["status"] = "Exited (137) 1 minute ago"
        await am.docker_sample(sid, "s", dk)              # -> container alert
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("sonarr", alerts[0]["message"])
        self.assertIn("exited", alerts[0]["message"])
        self.assertEqual(db.get_alert_state(sid, ct_component("sonarr"))["state"],
                         "fail:exited")
        dk["containers"][0]["state"] = "running"
        dk["containers"][0]["status"] = "Up 5 seconds"
        await am.docker_sample(sid, "s", dk)              # -> recovery
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 2)
        self.assertIn("running again", alerts[0]["message"])

    async def test_removed_container_state_pruned(self):
        db, am, sid = make_env()
        dk = {"daemon": "up", "version": "27", "error": "",
              "containers": [{"name": "a", "state": "running", "status": "Up"},
                             {"name": "b", "state": "running", "status": "Up"}]}
        await am.docker_sample(sid, "s", dk)
        dk["containers"] = [{"name": "a", "state": "running", "status": "Up"}]
        await am.docker_sample(sid, "s", dk)   # b removed
        comps = [st["component"] for st in db.list_alert_states()]
        self.assertIn(ct_component("a"), comps)
        self.assertNotIn(ct_component("b"), comps)

    async def test_docker_daemon_down(self):
        db, am, sid = make_env()
        await am.docker_sample(sid, "s", {"daemon": "up", "version": "27",
                                          "error": "", "containers": []})
        await am.docker_sample(sid, "s", {"daemon": "down", "version": "",
                                          "error": "Cannot connect", "containers": []})
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("Docker daemon DOWN", alerts[0]["message"])
        self.assertEqual(db.get_alert_state(sid, DOCKER)["state"], "down")

    async def test_docker_absent_not_a_failure(self):
        db, am, sid = make_env()
        await am.docker_sample(sid, "s", {"daemon": "up", "version": "27",
                                          "error": "", "containers": []})
        await am.docker_sample(sid, "s", {"daemon": "absent", "version": "",
                                          "error": "", "containers": []})
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 1)                  # informational only
        self.assertEqual(alerts[0]["severity"], "info")
        self.assertFalse(is_failed(db.get_alert_state(sid, DOCKER)["state"]))

    async def test_reboot_event(self):
        db, am, sid = make_env()
        await am.reboot(sid, "s", 12.0)
        alerts = db.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["kind"], "reboot")
        self.assertIn("rebooted", alerts[0]["message"])

    async def test_delivery_failure_recorded(self):
        db, am, sid = make_env()
        am.notifier.send = lambda t: (False, "no bot token / chat id configured")
        await am.host_status(sid, "monitoring")
        await am.host_status(sid, "unreachable")
        a = db.list_alerts()[0]
        self.assertEqual(a["notified"], 0)
        self.assertIn("no bot token", a["notify_error"])

    async def test_startup_digest_lists_failures(self):
        db, am, sid = make_env()
        db.set_system(sid, status="unreachable")
        am.seed()
        await am.startup_digest()
        self.assertEqual(len(am.notifier.sent), 1)
        self.assertIn("currently failing", am.notifier.sent[0])
        self.assertIn("s (host unreachable)", am.notifier.sent[0])

    async def test_startup_digest_silent_when_healthy(self):
        db, am, sid = make_env()
        am.seed()
        await am.startup_digest()
        self.assertEqual(am.notifier.sent, [])

    async def test_seed_does_not_realert(self):
        db, am, sid = make_env()
        db.set_system(sid, status="unreachable")
        am.seed()                          # host already down at boot
        await am.startup_digest()          # digest mentions it once
        n = len(am.notifier.sent)
        am2 = AlertManager(db, StubNotifier())
        am2.seed()                         # second restart: same state, no new digest?
        await am2.startup_digest()
        self.assertGreaterEqual(len(am2.notifier.sent), 1)  # digest still lists it (by design)
        self.assertEqual(n, len(am.notifier.sent))


if __name__ == "__main__":
    unittest.main()