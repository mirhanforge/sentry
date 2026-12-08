"""Unit tests for the OSV.dev fleet CVE checker (app/cvecheck.py + db methods)."""
import os
import tempfile
import time
import unittest

from app.cvecheck import (cve_aliases, cvss3_from_vector, ecosystem_for,
                          fixed_from_detail, parse_inventory,
                          severity_from_detail)
from app.db import DB


def _mkdb(path):
    return DB(path)


class ParseTests(unittest.TestCase):
    def test_inventory(self):
        out = ("OSID|debian|13\n"
               "openssl|3.5.9-1\n"
               "curl|8.16.0-1\n"
               "openssl|3.5.9-1\n"          # dup within host
               "base-files|13.9\n")
        os_id, ver, pkgs = parse_inventory(out)
        self.assertEqual((os_id, ver), ("debian", "13"))
        self.assertEqual(pkgs, [("openssl", "3.5.9-1"), ("curl", "8.16.0-1"),
                                ("base-files", "13.9")])

    def test_inventory_garbage_never_raises(self):
        os_id, ver, pkgs = parse_inventory("")
        self.assertEqual((os_id, ver, pkgs), ("none", "none", []))
        os_id, ver, pkgs = parse_inventory("OSID|\n|broken\n\x00junk|")
        self.assertIsInstance(pkgs, list)

    def test_ecosystem_mapping(self):
        self.assertEqual(ecosystem_for("debian", "13"), "Debian:13")
        self.assertEqual(ecosystem_for("ubuntu", "26.04"), "Ubuntu:26.04")
        self.assertEqual(ecosystem_for("ubuntu", "24.04.5"), "Ubuntu:24.04")
        self.assertIsNone(ecosystem_for("fedora", "41"))
        self.assertIsNone(ecosystem_for("debian", "none"))
        self.assertIsNone(ecosystem_for("ubuntu", ""))

    def test_cvss_known_vectors(self):
        # textbook values
        self.assertAlmostEqual(
            cvss3_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            9.8, places=1)
        self.assertAlmostEqual(
            cvss3_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H"),
            9.1, places=1)
        self.assertIsNone(cvss3_from_vector("garbage"))
        self.assertIsNone(cvss3_from_vector(""))

    def test_severity_word_and_vector(self):
        d = {"severity": [{"type": "Ubuntu", "score": "low"},
                          {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
        self.assertEqual(severity_from_detail(d), "low")  # word wins
        d2 = {"severity": [{"type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H"}]}
        self.assertEqual(severity_from_detail(d2), "high")  # 7.3 -> high
        self.assertEqual(severity_from_detail({}), "unknown")

    def test_fixed_and_aliases(self):
        d = {"id": "UBUNTU-CVE-2026-1", "aliases": ["CVE-2026-1", "GHSA-x"],
             "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [
                 {"introduced": "0"}, {"fixed": "8.5.0-2ubuntu10.11"}]}]}]}
        self.assertEqual(fixed_from_detail(d), "8.5.0-2ubuntu10.11")
        self.assertEqual(cve_aliases(d), ["CVE-2026-1"])
        d2 = {"id": "DEBIAN-CVE-2026-2",
              "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [
                  {"introduced": "0"}]}]}]}
        self.assertEqual(fixed_from_detail(d2), "")
        self.assertEqual(cve_aliases(d2), ["DEBIAN-CVE-2026-2"] and [])


class DbCveTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = _mkdb(os.path.join(self._tmp.name, "t.db"))

    def tearDown(self):
        self._tmp.cleanup()

    def _finding(self, fid="f1", chash="h1"):
        return self.db.cve_upsert_finding(
            fid, "DEBIAN-CVE-2026-1", '["CVE-2026-1"]', "Debian:13",
            "openssl", "3.5.9-1", ["web01"], "high", "3.5.10-1",
            "desc", "2026-11-17T09:17:25Z", chash)

    def test_upsert_new_update_same(self):
        is_new, is_upd = self._finding()
        self.assertTrue(is_new)
        self.assertFalse(is_upd)
        is_new, is_upd = self._finding()  # same content hash
        self.assertFalse(is_new)
        self.assertFalse(is_upd)
        is_new, is_upd = self._finding(chash="h2")  # severity/text changed
        self.assertFalse(is_new)
        self.assertTrue(is_upd)

    def test_prune_keeps_listed_only(self):
        self._finding("f1")
        self._finding("f2")
        removed = self.db.cve_prune(["f1"])
        self.assertEqual(removed, 1)
        ids = [f["id"] for f in self.db.cve_list_findings()]
        self.assertEqual(ids, ["f1"])
        self.assertEqual(self.db.cve_prune([]), 1)  # empty keep = wipe all
        self.assertEqual(self.db.cve_list_findings(), [])

    def test_job_roundtrip_and_interrupt(self):
        jid = self.db.cve_start_job()
        self.assertEqual(self.db.cve_latest_job()["status"], "running")
        self.db.cve_finish_job(jid, "done", "checked 9 systems",
                               packages=4200, vulns=120, new_count=7)
        job = self.db.cve_latest_job()
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["new_count"], 7)
        cutoff = self.db.cve_done_cutoff()
        self.assertGreater(cutoff, 0)
        jid2 = self.db.cve_start_job()
        self.db.interrupt_cve_jobs()
        self.assertEqual(self.db.cve_latest_job()["status"], "failed")

    def test_counts(self):
        self._finding("f1")
        self._finding("f2")
        c = self.db.cve_counts()
        self.assertEqual(c["total"], 2)
        self.assertEqual(c["new"], 2)  # no completed job yet -> all count
        self.assertEqual(c["systems"], 1)


if __name__ == "__main__":
    unittest.main()