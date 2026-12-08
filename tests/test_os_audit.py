"""Unit tests for credentialed audit parsing and OS-signature evaluation.

Run:  python -m unittest discover tests
"""
import json
import unittest
from pathlib import Path

from app.osscan.audit import (
    OSInventory, credential_matches, evaluate_os_plugins,
    parse_disks, parse_hardware, parse_pending, parse_smart, parse_temps,
    parse_unix, parse_windows,
)

PLUGIN_FILE = Path(__file__).resolve().parents[1] / "app" / "plugins" / "signatures.json"


class TestParseUnix(unittest.TestCase):
    OUTPUTS = {
        "uname": "Linux 5.9.0-25-generic x86_64",
        "os_release": 'PRETTY_NAME="Ubuntu 20.04.6 LTS"\nNAME="Ubuntu"',
        "sw_vers": "",
        "packages": "sudo 1.8.31-1ubuntu1.3\nbash 5.0.17-1\nlibc6 2.31\n",
        "users": "root|0|/bin/bash\nalice|1000|/bin/bash\ndeploy|1001|/usr/sbin/nologin",
        "groups": "root:0\nsudo:27\n",
        "empty_pw": "guest\n",
        "sshd_config": "permitrootlogin yes\npasswordauthentication yes\n",
        "sysctl": "1",
        "services": "ssh.service enabled\nnginx.service enabled\ngarp.unit disabled\n",
        "logged_in": "",
    }

    def setUp(self):
        self.inv = parse_unix(self.OUTPUTS)

    def test_os(self):
        self.assertEqual(self.inv.family, "linux")
        self.assertEqual(self.inv.os_name, "Ubuntu 20.04.6 LTS")
        self.assertEqual(self.inv.kernel, "5.9.0-25-generic")

    def test_packages_users(self):
        self.assertIn({"name": "sudo", "version": "1.8.31-1ubuntu1.3"}, self.inv.packages)
        self.assertEqual(len(self.inv.users), 3)
        self.assertEqual(self.inv.empty_pw, ["guest"])

    def test_config(self):
        self.assertEqual(self.inv.config["permitrootlogin"], "yes")
        self.assertEqual(self.inv.config["ip_forward"], "1")
        self.assertIn("ssh.service", self.inv.services)

    def test_findings(self):
        plugins = json.loads(PLUGIN_FILE.read_text())["plugins"]
        os_plugins = [p for p in plugins if p["detection"]["type"] == "os"]
        hits = {p["id"]: ev for p, ev in evaluate_os_plugins(os_plugins, self.inv)}
        self.assertIn("SEN-7001", hits)   # sudo Baron Samedit
        self.assertIn("SEN-7005", hits)   # Dirty Pipe: 5.9 kernel in range
        self.assertIn("SEN-7025", hits)   # PermitRootLogin yes
        self.assertIn("SEN-7028", hits)   # empty password accounts
        self.assertIn("SEN-7029", hits)   # ip forwarding
        self.assertNotIn("SEN-7003", hits)  # bash 5.0 is fine
        self.assertNotIn("SEN-7006", hits)  # kernel not < 3.17


class TestParseWindows(unittest.TestCase):
    PAYLOAD = {
        "os": {"caption": "Microsoft Windows 7 Ultimate", "version": "6.1.7601",
               "build": "7601", "cs": "LEGACY-PC"},
        "hotfixes": [{"id": "KB2534313"}, {"id": "KB3125574"}],
        "users": [{"name": "Administrator", "sid": "S-1-5-21-1-500", "disabled": False}],
        "admins": ["LEGACY-PC\\Administrator"],
        "software": [{"name": "Notepad++", "version": "7.6.3", "publisher": "Notepad++"}],
        "services": [{"name": "TermService", "display": "Remote Desktop Services"}],
        "config": {"firewall": [{"name": "Domain", "enabled": False}],
                   "uac": 1, "rdp": 0, "smb1": True, "admin_enabled": True},
    }

    def setUp(self):
        self.inv = parse_windows(self.PAYLOAD)

    def test_fields(self):
        self.assertEqual(self.inv.family, "windows")
        self.assertEqual(self.inv.hotfixes, ["KB2534313", "KB3125574"])
        self.assertEqual(self.inv.software[0]["name"], "Notepad++")

    def test_findings(self):
        plugins = json.loads(PLUGIN_FILE.read_text())["plugins"]
        os_plugins = [p for p in plugins if p["detection"]["type"] == "os"]
        hits = {p["id"]: ev for p, ev in evaluate_os_plugins(os_plugins, self.inv)}
        self.assertIn("SEN-7010", hits)   # Windows 7 EOL
        self.assertIn("SEN-7011", hits)   # MS17-010 KBs missing
        self.assertIn("SEN-7012", hits)   # BlueKeep KBs missing
        self.assertIn("SEN-7013", hits)   # kb_lag: latest KB3125574 < KB5004945
        self.assertIn("SEN-7021", hits)   # firewall off
        self.assertIn("SEN-7022", hits)   # SMBv1 on
        self.assertIn("SEN-7023", hits)   # RDP on
        self.assertIn("SEN-7024", hits)   # built-in admin enabled
        self.assertNotIn("SEN-7020", hits)  # UAC still on


class TestPatchedWindows(unittest.TestCase):
    def test_modern_host_no_patch_findings(self):
        plugins = json.loads(PLUGIN_FILE.read_text())["plugins"]
        os_plugins = [p for p in plugins if p["detection"]["type"] == "os"]
        inv = OSInventory(family="windows", caption="Microsoft Windows 11 Pro",
                          os_name="Microsoft Windows 11 Pro",
                          hotfixes=["KB5039212", "KB5041585"])
        inv.config = {"firewall": [{"name": "Domain", "enabled": True}],
                      "uac": 1, "rdp": 1, "smb1": False, "admin_enabled": False}
        hits = {p["id"] for p, _ in evaluate_os_plugins(os_plugins, inv)}
        self.assertEqual(hits, set())


class TestCredentialMatching(unittest.TestCase):
    def test_empty_matches_all(self):
        self.assertTrue(credential_matches({"host_pattern": ""}, "10.1.2.3"))

    def test_glob_csv(self):
        cred = {"host_pattern": "192.168.1.*, 10.0.0.5"}
        self.assertTrue(credential_matches(cred, "192.168.1.7"))
        self.assertTrue(credential_matches(cred, "10.0.0.5"))
        self.assertFalse(credential_matches(cred, "172.16.0.1"))

    def test_name_matches_ip_target_via_aliases(self):
        # target scanned as IP; credential pattern is the hostname — aliases bridge them
        cred = {"host_pattern": "webserver.local"}
        aliases = {"192.168.1.153", "webserver.local"}
        self.assertTrue(credential_matches(cred, aliases))
        self.assertFalse(credential_matches(cred, {"192.168.1.99", "other.host"}))

    def test_resolved_ips_bridge_cidr_scans_without_ptr(self):
        # CIDR scan: target is only an IP (no PTR); cred carries pre-resolved ips
        cred = {"host_pattern": "webserver.local", "ips": ["192.168.1.153"]}
        self.assertTrue(credential_matches(cred, {"192.168.1.153"}))
        self.assertFalse(credential_matches(cred, {"192.168.1.154"}))


class TestParsePending(unittest.TestCase):
    APT = (
        "PM:apt\n"
        "wget/noble-updates,noble-security 1.21.4-1ubuntu4.1 amd64 [upgradable from: 1.21.4-1ubuntu4]\n"
        "openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n"
        "htop/noble 3.3.0-1 amd64 [upgradable from: 3.2.2-2]\n"
    )
    DNF = (
        "PM:dnf\n"
        "\n"
        "kernel.x86_64         5.14.0-503.el9        baseos\n"
        "sudo.x86_64           1.9.15-4.el9         appstream\n"
    )

    def test_apt(self):
        p = parse_pending(self.APT)
        self.assertEqual(p["pm"], "apt")
        self.assertEqual(p["count"], 3)
        self.assertEqual(p["security"], 2)   # two lines mention a *-security pocket
        self.assertEqual(p["sample"][0]["name"], "wget")
        self.assertEqual(p["sample"][0]["from"], "1.21.4-1ubuntu4")
        self.assertEqual(p["sample"][0]["to"], "1.21.4-1ubuntu4.1")

    def test_dnf(self):
        p = parse_pending(self.DNF)
        self.assertEqual(p["pm"], "dnf")
        self.assertEqual(p["count"], 2)
        self.assertEqual(p["security"], 0)

    def test_no_updates(self):
        self.assertEqual(parse_pending("PM:apt\n")["count"], 0)
        self.assertEqual(parse_pending("")["pm"], "none")

    def test_error_blob_ignored(self):
        p = parse_pending("PM:apt\n__error__: timed out\n")
        self.assertEqual(p["count"], 0)


class TestSmartParsing(unittest.TestCase):
    ATA = """DISK /dev/sda
Device Model:     WDC WD20EFRX-68AX9N0
Serial Number:    WD-WMAWU0069855
Firmware Version: 80.00A80
SMART support is: Available - device has SMART capability.
SMART support is: Enabled
SMART overall-health self-assessment test result: PASSED
=== START OF READ SMART DATA SECTION ===
SMART Attributes Data Structure revision number: 16
Vendor Specific SMART Attributes with Thresholds:
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  5 Reallocated_Sector_Ct   0x0033   194   194   140    Pre-fail  Always       -       6
  9 Power_On_Hours          0x0012   039   039   000    Old_age   Always       -       44673
194 Temperature_Celsius     0x0022   111   091   000    Old_age   Always       -       39
197 Current_Pending_Sector  0x0012   200   200   000    Old_age   Always       -       0
"""
    NVME = """DISK /dev/nvme0n1
Model Number: Samsung SSD 980 PRO 1TB
Serial Number: S6EGNX0T123456
Firmware Version: 3B4QGQXM
SMART support is: Available - device has SMART capability.
SMART support is: Enabled
=== START OF READ SMART DATA SECTION ===
SMART/Health Information (NVMe Log 0x06, NSID 0xffffffff)
Critical Warning:                   0x00
Temperature:                        41 Celsius
Available Spare:                    100%
Available Spare Threshold:          10%
Percentage Used:                    85%
Power On Hours:                     8,760
Media and Data Integrity Errors:    0
"""

    def test_ata_attrs(self):
        disks = parse_smart(self.ATA)
        self.assertEqual(len(disks), 1)
        d = disks[0]
        self.assertEqual(d["model"], "WDC WD20EFRX-68AX9N0")
        self.assertEqual(d["health"], "PASSED")
        self.assertEqual(d["temp_c"], 39)
        self.assertEqual(d["power_on_hours"], 44673)
        realloc = next(a for a in d["attrs"] if a["name"] == "Reallocated_Sector_Ct")
        self.assertEqual(realloc["raw_i"], 6)
        self.assertEqual(realloc["type"], "Prefail")  # "Pre-fail" normalized

    def test_nvme(self):
        d = parse_smart(self.NVME)[0]
        self.assertEqual(d["health"], "PASSED")
        self.assertEqual(d["temp_c"], 41)
        self.assertEqual(d["wear_pct"], 85)
        self.assertEqual(d["power_on_hours"], 8760)  # thousand separators stripped

    def test_merge_and_evaluate(self):
        plugins = json.loads(PLUGIN_FILE.read_text())["plugins"]
        os_plugins = [p for p in plugins if p["detection"]["type"] == "os"]
        lsblk = "sda disk 252G WDC WD20EFRX WD-WMAWU0069855 1\nzd0 disk 32G  0\n"
        inv = OSInventory(family="linux")
        inv.disks = parse_disks(lsblk, self.ATA + self.NVME)
        hits = {p["id"]: ev for p, ev in evaluate_os_plugins(os_plugins, inv)}
        self.assertIn("SEN-7041", hits)   # realloc raw=6 > 0 → sectors finding
        self.assertNotIn("SEN-7040", hits)  # value 194 > threshold 140, not FAILING → no prefail hit
        self.assertIn("SEN-7042", hits)   # NVMe 85% wear → endurance finding
        self.assertNotIn("SEN-7043", hits)  # 39/41 C below 50
        self.assertTrue(any("WD-WMAWU0069855" in (d.get("serial") or "") for d in inv.disks))

    def test_reboot_and_sudo(self):
        inv = OSInventory(family="linux")
        inv.hardware = parse_hardware(
            "Architecture: x86_64\nModel name: AMD Ryzen 9 5950X 16-Core Processor\nCPU(s): 32\nCORES 32",
            "MemTotal:       65536 kB\nSwapTotal:       0 kB\n",
            "123456.78 234567.0", "REBOOT_REQ Reboot is required due to security update\n6.8.0-31-generic",
            "User monitor may run the following commands on webserver:\n    (ALL) NOPASSWD: /usr/sbin/smartctl")
        self.assertEqual(inv.hardware["cpu_model"], "AMD Ryzen 9 5950X 16-Core Processor")
        self.assertEqual(inv.hardware["ram_mb"], 64)
        self.assertEqual(inv.hardware["running_kernel"], "6.8.0-31-generic")
        self.assertTrue(inv.hardware["sudo_nopw"])
        self.assertEqual(inv.hardware["sudo_scope"], "restricted")  # smartctl-only allow-list
        plugins = [p for p in json.loads(PLUGIN_FILE.read_text())["plugins"]
                   if p["detection"]["type"] == "os"]
        hits = {p["id"] for p, _ in evaluate_os_plugins(plugins, inv)}
        self.assertIn("SEN-7045", hits)    # reboot required
        self.assertNotIn("SEN-7046", hits)  # restricted NOPASSWD is the *recommended* setup

    def test_sudo_nopw_full_scope(self):
        inv = OSInventory(family="linux")
        inv.hardware = parse_hardware("", "", "", "",
            "User monitor may run the following commands on host:\n    (ALL) NOPASSWD: ALL")
        self.assertEqual(inv.hardware["sudo_scope"], "full")
        plugins = [p for p in json.loads(PLUGIN_FILE.read_text())["plugins"]
                   if p["detection"]["type"] == "os"]
        hits = {p["id"] for p, _ in evaluate_os_plugins(plugins, inv)}
        self.assertIn("SEN-7046", hits)

    def test_temps(self):
        t = parse_temps("HW coretemp|Package id 0|49000\nHW nvme|Composite|41000\nTZ acpitz|38000\nHW junk|bad|notanumber\n")
        self.assertEqual([x["name"] for x in t], ["Package id 0", "Composite", "thermal:acpitz"])
        self.assertEqual(t[0]["c"], 49.0)

    def test_smart_missing(self):
        inv = OSInventory(family="linux")
        inv.disks = parse_disks("sda disk 42G Samsung SSD 870 EVO S6Y1N1234 0\n", "DISK /dev/sda\n")
        plugins = [p for p in json.loads(PLUGIN_FILE.read_text())["plugins"]
                   if p["detection"]["type"] == "os"]
        hits = {p["id"] for p, _ in evaluate_os_plugins(plugins, inv)}
        self.assertIn("SEN-7044", hits)

    def test_smart_missing_skips_virtual_disks(self):
        inv = OSInventory(family="linux")
        inv.disks = parse_disks("vda disk 52G QEMU HARDDISK 0\n", "DISK /dev/vda\n")
        plugins = [p for p in json.loads(PLUGIN_FILE.read_text())["plugins"]
                   if p["detection"]["type"] == "os"]
        hits = {p["id"] for p, _ in evaluate_os_plugins(plugins, inv)}
        self.assertNotIn("SEN-7044", hits)  # virtio disks genuinely have no SMART

    def test_prefail_failing_now(self):
        bad = ("DISK /dev/sdb\nDevice Model:     Hitachi HDS723020BLA642\n"
               "SMART overall-health self-assessment test result: FAILED\n"
               "ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      "
               "UPDATED  WHEN_FAILED RAW_VALUE\n"
               "  5 Reallocated_Sector_Ct   0x0033   133   133   140    Pre-fail  "
               "Always       FAILING_NOW 120\n")
        d = parse_smart(bad)[0]
        self.assertEqual(d["health"], "FAILED")
        inv = OSInventory(family="linux")
        inv.disks = parse_smart(bad)
        plugins = [p for p in json.loads(PLUGIN_FILE.read_text())["plugins"]
                   if p["detection"]["type"] == "os"]
        hits = {p["id"] for p, _ in evaluate_os_plugins(plugins, inv)}
        self.assertIn("SEN-7040", hits)
        self.assertIn("SEN-7041", hits)


if __name__ == "__main__":
    unittest.main()
