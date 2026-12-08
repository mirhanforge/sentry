"""Unit tests for the patch-status module (parsers, hub classification,
overview aggregation). No SSH, no network."""
import json
import os
import tempfile
import unittest

from app.db import DB
from app.patchmon import (compute_overview, hub_image_update, hub_repo_for,
                          parse_patch_output, smart_disk_issues)

APT_OUT = """PM apt
UP|linux-image-generic|6.12.0-1|6.12.0-2|no
UP|openssl|3.5.1-1ubuntu1|3.5.2-1ubuntu1|yes
UP|curl|8.14.0-1|8.15.0-1|yes
UP|foo|1.0|1.1|no
REBOOT|yes|Package linux-image-generic needs reboot
DKSTATE up
DKVER 29.9.0
DKIMG nginx:1.27|sha256:abc123|deadbeef|2026-05-01 12:00:00 +0000 UTC
DKIMG myapp:latest||cafe1234|2026-11-01 08:00:00 +0000 UTC
DKENG 1
"""


class TestParsePatchOutput(unittest.TestCase):
    def test_full_sample(self):
        p = parse_patch_output(APT_OUT)
        self.assertEqual(p["pm"], "apt")
        self.assertEqual(p["pending_count"], 4)
        self.assertEqual(p["security_count"], 2)
        self.assertEqual(p["reboot_required"], 1)
        self.assertIn("reboot", p["reboot_reason"])
        self.assertEqual(p["dk_state"], "up")
        self.assertEqual(p["dk_version"], "29.9.0")
        self.assertEqual(p["dk_engine_update"], 1)
        self.assertEqual(len(p["images"]), 2)
        self.assertEqual(p["images"][0]["image"], "nginx:1.27")
        self.assertEqual(p["images"][0]["age_days"] if p["images"][0]["age_days"] is not None else -1,
                         parse_age_check(p["images"][0]["created"]))

    def test_security_line_override(self):
        p = parse_patch_output("PM dnf\nSEC 5\nUP|kernel||6.18.1|updates\n")
        self.assertEqual(p["pm"], "dnf")
        self.assertEqual(p["security_count"], 5)
        self.assertEqual(p["pending_count"], 1)

    def test_garbage_never_raises(self):
        p = parse_patch_output("garbage\n\nUP|\nREBOOT|\nDKIMG\n")
        self.assertEqual(p["pending_count"], 0)
        self.assertEqual(p["reboot_required"], 0)

    def test_empty(self):
        p = parse_patch_output("")
        self.assertEqual(p["pm"], "")
        self.assertEqual(p["images"], [])


def parse_age_check(created):
    """Recompute expected age using the same date logic (keeps test honest
    without hardcoding a moving target)."""
    import datetime as dt
    import re as _re
    m = _re.match(r"(\d{4})-(\d{2})-(\d{2})", created)
    d = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return max(0, (dt.date.today() - d).days)


class TestHubRepoFor(unittest.TestCase):
    def test_docker_hub(self):
        self.assertEqual(hub_repo_for("nginx:1.27"), "library/nginx")
        self.assertEqual(hub_repo_for("myuser/myapp:latest"), "myuser/myapp")
        self.assertEqual(hub_repo_for("redis"), "library/redis")

    def test_external_regists(self):
        self.assertIsNone(hub_repo_for("ghcr.io/org/app:1"))
        self.assertIsNone(hub_repo_for("quay.io/prometheus/node-exporter:latest"))
        self.assertIsNone(hub_repo_for("10.0.0.5:5000/app:1"))
        self.assertIsNone(hub_repo_for("localhost/app:1"))

    def test_local_and_garbage(self):
        self.assertIsNone(hub_repo_for("<none>:<none>"))
        self.assertIsNone(hub_repo_for(""))
        # untagged refs mean :latest (docker semantics)
        self.assertEqual(hub_repo_for("nocolon"), "library/nocolon")


class TestHubImageUpdate(unittest.TestCase):
    def test_no_local_digest_is_unknown(self):
        self.assertEqual(hub_image_update("library/nginx", "latest", ""), "unknown")

    def test_network_failure_is_unknown(self):
        # nonexistent repo -> 404 -> 'unknown', never 'available'
        self.assertEqual(hub_image_update("sentry-test-nonexistent-repo-xyz",
                                          "latest", "sha256:" + "0" * 64), "unknown")


class TestSmartDiskIssues(unittest.TestCase):
    def _snap(self, disks):
        return {"ts": 1.0, "data": {"disks": disks}}

    def test_healthy(self):
        snap = self._snap([{"name": "/dev/sda", "smart": True, "health": "PASSED",
                            "attrs": [{"name": "Reallocated_Sector_Ct", "raw_i": 0},
                                      {"name": "Current_Pending_Sector", "raw_i": 0}]}])
        self.assertEqual(smart_disk_issues(snap), [])

    def test_virtual_disk_ignored(self):
        snap = self._snap([{"name": "/dev/sda", "smart": False, "health": "unknown"}])
        self.assertEqual(smart_disk_issues(snap), [])

    def test_failing_health(self):
        snap = self._snap([{"name": "/dev/sdb", "smart": True, "health": "FAILED", "attrs": []}])
        issues = smart_disk_issues(snap)
        self.assertEqual(len(issues), 1)
        self.assertIn("FAILED", issues[0]["issues"])

    def test_bad_sector_counters(self):
        snap = self._snap([{"name": "/dev/nvme0n1", "smart": True, "health": "PASSED",
                            "attrs": [{"name": "Reallocated_Sector_Ct", "raw_i": 0},
                                      {"name": "Current_Pending_Sector", "raw_i": 7}]}])
        issues = smart_disk_issues(snap)
        self.assertEqual(len(issues), 1)
        self.assertIn("pending", issues[0]["issues"])

    def test_none_snapshot(self):
        self.assertEqual(smart_disk_issues(None), [])
        self.assertEqual(smart_disk_issues({"ts": 1, "data": None}), [])


class TestComputeOverview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        self.db = DB(self.tmp.name)
        # two systems: one clean+monitored, one unreachable
        self.db.conn.execute("INSERT INTO credentials (id,name,type,host_pattern,port,username,auth,created_at)"
                             " VALUES ('c1','test','ssh','',22,'u','{}',1)")
        self.db.conn.execute("INSERT INTO systems (id,name,host,port,cred_id,enabled,status,added_at)"
                             " VALUES ('s1','clean','clean.local',22,'c1',1,'monitoring',1)")
        self.db.conn.execute("INSERT INTO systems (id,name,host,port,cred_id,enabled,status,added_at)"
                             " VALUES ('s2','down1','down1.local',22,'c1',1,'unreachable',2)")
        self.db.conn.execute("INSERT INTO systems (id,name,host,port,cred_id,enabled,status,added_at)"
                             " VALUES ('s3','paused','paused.local',22,'c1',0,'disabled',3)")
        # patch rows
        self.db.upsert_system_patches("s1", pm="apt", pending_count=0, reboot_required=0)
        self.db.upsert_system_patches("s2", pm="apt", pending_count=3, security_count=1,
                                      reboot_required=1, error="")
        # scan coverage for s2's host with medium+high findings
        self.db.conn.execute("INSERT INTO scans (id,name,targets,port_profile,ports_count,opts,status,started_at,finished_at)"
                             " VALUES ('sc1','s','[]','top100',2,'{}','completed',1,2)")
        self.db.conn.execute("INSERT INTO hosts (scan_id,address,status,open_ports,critical,high,medium,low,info)"
                             " VALUES ('sc1','down1.local','up',2,0,1,2,0,0)")
        self.db.conn.execute("INSERT INTO hosts (scan_id,address,status,open_ports,critical,high,medium,low,info)"
                             " VALUES ('sc1','clean.local','up',2,0,0,0,0,0)")
        # SMART issue on s1
        self.db.conn.execute("INSERT INTO smart_snapshots (system_id,ts,data) VALUES (?,?,?)",
                             ("s1", 1.0, json.dumps({"disks": [
                                 {"name": "/dev/sda", "smart": True, "health": "PASSED", "attrs": []},
                                 {"name": "/dev/sdb", "smart": True, "health": "FAILED", "attrs": []}]})))
        self.db.conn.commit()

    def tearDown(self):
        self.db.conn.close()
        os.unlink(self.tmp.name)

    def test_patch_job_state_roundtrip(self):
        """set_patch_job must build a valid UPDATE (regression: missing =?
        placeholders produced 'near \",\": syntax error')."""
        self.db.ensure_patch_row("s1")
        self.db.set_patch_job("s1", "installing", "installing updates via apt…")
        row = self.db.get_system_patches("s1")
        self.assertEqual(row["job_state"], "installing")
        self.assertIn("apt", row["job_msg"])
        self.db.set_patch_job("s1", "done", "updates installed via apt",
                              output="x" * 7000)
        row = self.db.get_system_patches("s1")
        self.assertEqual(row["job_state"], "done")
        self.assertEqual(len(row["job_output"]), 6000)  # tail capped
        # job fields survive a status refresh upsert
        self.db.upsert_system_patches("s1", pm="apt", pending_count=0)
        row = self.db.get_system_patches("s1")
        self.assertEqual(row["job_state"], "done")
        self.assertEqual(row["pending_count"], 0)

    def test_overview(self):
        ov = compute_overview(self.db)
        self.assertEqual([x["name"] for x in ov["offline"]], ["down1"])
        self.assertEqual([x["name"] for x in ov["needs_patch"]], ["down1"])
        self.assertTrue(ov["needs_patch"][0]["reboot"])
        self.assertEqual([x["name"] for x in ov["vuln"]], ["down1"])
        self.assertEqual(ov["vuln"][0]["high"], 1)
        self.assertEqual(ov["vuln"][0]["medium"], 2)
        self.assertEqual([x["name"] for x in ov["smart_issues"]], ["clean"])
        self.assertEqual(ov["systems_total"], 3)
        # paused systems are excluded from KPIs entirely
        self.assertNotIn("paused", [x["name"] for x in ov["offline"]])


if __name__ == "__main__":
    unittest.main()