"""Unit tests for Sentry internals (no network required).

Run:  python -m unittest discover tests
"""
import json
import unittest
from pathlib import Path

from app.scanner.matcher import cmp_versions, match_banner_plugin
from app.scanner.net import expand_targets, parse_port_spec
from app.scanner.services import ServiceInfo, identify
from app.scanner.der import parse_certificate

PLUGIN_FILE = Path(__file__).resolve().parents[1] / "app" / "plugins" / "signatures.json"


def svc(port, banner, service=None):
    return ServiceInfo(port=port, service=service or identify(port, banner), banner=banner)


class TestVersionCompare(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(cmp_versions("1.2.3", "1.2.3"), 0)
        self.assertEqual(cmp_versions("1.2.4", "1.2.3"), 1)
        self.assertEqual(cmp_versions("1.10", "1.9"), 1)
        self.assertEqual(cmp_versions("7.4p1", "7.4"), 1)
        self.assertEqual(cmp_versions("9.6p1", "9.8"), -1)
        self.assertEqual(cmp_versions("1.13.6", "1.13.3"), 1)


class TestPortParsing(unittest.TestCase):
    def test_spec(self):
        self.assertEqual(parse_port_spec("22,80,443"), [22, 80, 443])
        self.assertEqual(parse_port_spec("8000-8003"), [8000, 8001, 8002, 8003])
        self.assertEqual(parse_port_spec("80,80,1-2"), [1, 2, 80])

    def test_bad(self):
        with self.assertRaises(ValueError):
            parse_port_spec("8O")

    def test_cidr(self):
        t = expand_targets("192.168.1.0/30", max_hosts=10)
        self.assertEqual(t, ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(expand_targets("a.com, b.com\na.com"), ["a.com", "b.com"])
        self.assertEqual(len(expand_targets("10.0.0.0/24", max_hosts=5)), 5)


class TestSignatures(unittest.TestCase):
    def setUp(self):
        self.plugins = json.loads(PLUGIN_FILE.read_text())["plugins"]
        self.by_id = {p["id"]: p for p in self.plugins}

    def test_schema(self):
        for p in self.plugins:
            for key in ("id", "name", "family", "severity", "cvss", "description",
                        "solution", "detection"):
                self.assertIn(key, p, f"{p.get('id')} missing {key}")
            self.assertIn(p["severity"], ("critical", "high", "medium", "low", "info"))
            self.assertIn(p["detection"]["type"], ("banner", "port", "probe", "synth", "os"))

    def test_openssh_ranges(self):
        p_enum = self.by_id["SEN-2004"]
        self.assertIsNotNone(match_banner_plugin(p_enum, svc(22, "SSH-2.0-OpenSSH_7.4p1 Debian")))
        self.assertIsNone(match_banner_plugin(p_enum, svc(22, "SSH-2.0-OpenSSH_9.6p1")))
        p_reg = self.by_id["SEN-2006"]
        self.assertIsNotNone(match_banner_plugin(p_reg, svc(22, "SSH-2.0-OpenSSH_8.9p1")))
        self.assertIsNone(match_banner_plugin(p_reg, svc(22, "SSH-2.0-OpenSSH_9.8")))

    def test_apache_traversal(self):
        p = self.by_id["SEN-2008"]
        self.assertIsNotNone(match_banner_plugin(p, svc(80, "Apache/2.4.49 (Unix)", "http")))
        self.assertIsNone(match_banner_plugin(p, svc(80, "Apache/2.4.51 (Unix)", "http")))

    def test_nginx(self):
        p = self.by_id["SEN-2009"]
        self.assertIsNotNone(match_banner_plugin(p, svc(80, "nginx/1.12.0", "http")))
        self.assertIsNone(match_banner_plugin(p, svc(80, "nginx/1.24.0", "http")))

    def test_vsftpd_backdoor(self):
        p = self.by_id["SEN-2003"]
        self.assertIsNotNone(match_banner_plugin(p, svc(21, "220 (vsFTPd 2.3.4)")))
        self.assertIsNone(match_banner_plugin(p, svc(21, "220 (vsFTPd 3.0.5)")))

    def test_port_plugin(self):
        p = self.by_id["SEN-1101"]
        det = p["detection"]
        self.assertIn(23, det["ports"])


class TestDER(unittest.TestCase):
    def test_rejects_garbage(self):
        # must not raise on malformed input
        self.assertIsInstance(parse_certificate(b"\x30\x03\x02\x01\x00"), dict)


if __name__ == "__main__":
    unittest.main()
