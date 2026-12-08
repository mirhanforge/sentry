"""Unit tests for fleet infra-issue computation (app/infra.py)."""
import os
import tempfile
import time
import unittest

from app.db import DB
from app.infra import infra_issues


def _mkdb(path):
    db = DB(path)
    db.conn.execute("INSERT INTO credentials (id,name,type,host_pattern,port,username,auth,created_at)"
                    " VALUES ('c1','test','ssh','',22,'u','{}',1)")
    db.conn.execute("INSERT INTO systems (id,name,host,port,cred_id,enabled,status,added_at)"
                    " VALUES ('s1','t1','10.0.0.1',22,'c1',1,'monitoring',1)")
    db.conn.commit()
    return db, "s1"


class InfraIssuesTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db, self.sid = _mkdb(os.path.join(self._tmp.name, "t.db"))
        self.now = time.time()

    def tearDown(self):
        self._tmp.cleanup()

    def _metric(self, dt, cpu=5.0, mem=30.0, disk=20.0, sensors=None):
        self.db.insert_metric(self.sid, {
            "ts": self.now - dt, "cpu": cpu, "mem_pct": mem, "disk_pct": disk,
            "sensors": sensors if sensors is not None else []})

    def test_clean_fleet(self):
        self._metric(10, cpu=5.0, mem=30.0, disk=40.0,
                     sensors=[{"name": "x", "c": 50.0}])
        self.assertEqual(infra_issues(self.db), [])

    def test_disk_issue(self):
        self._metric(10, disk=87.0)
        issues = infra_issues(self.db)
        self.assertEqual([i["kind"] for i in issues], ["disk"])
        self.assertIn("87% full", issues[0]["detail"])
        self.assertEqual(issues[0]["system"], "t1")

    def test_disk_below_threshold_ignored(self):
        self._metric(10, disk=79.0)
        self.assertEqual(infra_issues(self.db), [])

    def test_sustained_cpu_flagged_mem_not(self):
        for dt in (7000, 3600, 100):
            self._metric(dt, cpu=85.0, mem=40.0)
        issues = infra_issues(self.db)
        kinds = [i["kind"] for i in issues]
        self.assertIn("cpu", kinds)
        self.assertNotIn("mem", kinds)
        cpu = next(i for i in issues if i["kind"] == "cpu")
        self.assertAlmostEqual(cpu["value"], 85.0, places=1)

    def test_cpu_spikes_below_average_not_flagged(self):
        # brief spikes: 2h average stays under 80
        for dt in (7000, 3600, 100):
            self._metric(dt, cpu=20.0, mem=30.0)
        self._metric(50, cpu=99.0, mem=30.0)
        kinds = [i["kind"] for i in infra_issues(self.db)]
        self.assertNotIn("cpu", kinds)

    def test_sustained_mem_flagged(self):
        for dt in (7000, 3600, 100):
            self._metric(dt, cpu=10.0, mem=84.0)
        kinds = [i["kind"] for i in infra_issues(self.db)]
        self.assertIn("mem", kinds)
        self.assertNotIn("cpu", kinds)

    def test_temp_issue(self):
        for dt in (3500, 3200, 2900):
            self._metric(dt, sensors=[{"name": "Tctl", "c": 88.0}])
        issues = [i for i in infra_issues(self.db) if i["kind"] == "temp"]
        self.assertEqual(len(issues), 1)
        self.assertIn("Tctl", issues[0]["detail"])
        self.assertAlmostEqual(issues[0]["value"], 88.0, places=1)

    def test_temp_single_blip_not_consistent(self):
        # one bucket sample only -> not "consistent", must not flag
        self._metric(100, sensors=[{"name": "Tctl", "c": 99.0}])
        kinds = [i["kind"] for i in infra_issues(self.db)]
        self.assertNotIn("temp", kinds)

    def test_temp_below_threshold_ignored(self):
        for dt in (3500, 3200, 2900):
            self._metric(dt, sensors=[{"name": "Tctl", "c": 70.0}])
        kinds = [i["kind"] for i in infra_issues(self.db)]
        self.assertNotIn("temp", kinds)

    def test_high_severity_sorting(self):
        # disk 95 (high) + temp 88 (warn) -> high first
        self._metric(10, disk=95.0, sensors=[{"name": "T", "c": 88.0}])
        self._metric(3200, disk=20.0, sensors=[{"name": "T", "c": 88.0}])
        issues = infra_issues(self.db)
        self.assertEqual(issues[0]["severity"], "high")
        self.assertEqual(issues[0]["kind"], "disk")
        self.assertEqual(issues[-1]["kind"], "temp")


if __name__ == "__main__":
    unittest.main()