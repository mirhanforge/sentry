"""Unit tests for the live-monitor sampler parser."""
import unittest

from app.monitor import parse_sample


class TestParseSample(unittest.TestCase):
    OUT = """TS 1763000000
CPU 12.5
NET 100.5 20.3
LOAD 0.52 0.41 0.30
MEM 65536000 12345678 18.8
SWAP 2048
DISK 45
TEMP 62
SENSORS Package id 0|49000;Composite|62000;thermal:acpitz|38000;junk|abc
"""

    def test_full_sample(self):
        m = parse_sample(self.OUT)
        self.assertEqual(m["ts"], 1763000000)
        self.assertEqual(m["cpu"], 12.5)
        self.assertEqual(m["net_rx_kbps"], 100.5)
        self.assertEqual(m["load1"], 0.52)
        self.assertEqual(m["mem_total_mb"], 64000)
        self.assertEqual(m["mem_used_mb"], 12056)
        self.assertEqual(m["disk_pct"], 45.0)
        self.assertEqual(m["temp_max"], 62.0)
        self.assertEqual(m["sensors"][0]["name"], "Composite")
        self.assertEqual(len(m["sensors"]), 3)  # junk|abc dropped

    def test_partial_and_garbage(self):
        m = parse_sample("TS 5\nDISK 10\nTEMP 999\n")  # temp out of range ignored
        self.assertEqual(m["disk_pct"], 10.0)
        self.assertNotIn("temp_max", m)
        self.assertIsNone(parse_sample(""))
        self.assertIsNone(parse_sample("garbage line\nanother\n"))

    def test_negative_net_delta(self):
        # counter wrap clamped host-side, parser just parses
        m = parse_sample("TS 1\nNET 0 0\n")
        self.assertEqual(m["net_tx_kbps"], 0.0)


if __name__ == "__main__":
    unittest.main()
