"""Normalize credentialed audit output into an inventory and evaluate 'os' signatures."""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from ..scanner.matcher import cmp_versions


@dataclass
class OSInventory:
    family: str = "unknown"          # linux | macos | bsd | windows
    os_name: str = ""                # pretty name / caption
    kernel: str = ""                 # linux/bsd kernel
    caption: str = ""                # windows caption
    packages: list[dict] = field(default_factory=list)
    users: list[dict] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    empty_pw: list[str] = field(default_factory=list)
    hotfixes: list[str] = field(default_factory=list)   # KB ids
    software: list[dict] = field(default_factory=list)  # windows
    services: list[str] = field(default_factory=list)
    config: dict = field(default_factory=dict)          # sshd keys / win config
    pending: dict = field(default_factory=dict)         # pending OS updates
    disks: list[dict] = field(default_factory=list)     # lsblk + SMART data
    temps: list[dict] = field(default_factory=list)     # hwmon/thermal sensors
    hardware: dict = field(default_factory=dict)        # cpu/ram/uptime/sudo
    sockets: list[str] = field(default_factory=list)    # listening sockets
    containers: list[dict] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        return {
            "family": self.family, "os_name": self.os_name, "kernel": self.kernel,
            "caption": self.caption, "packages": self.packages, "users": self.users,
            "groups": self.groups, "empty_pw": self.empty_pw, "hotfixes": self.hotfixes,
            "software": self.software, "services": self.services, "config": self.config,
            "pending": self.pending, "disks": self.disks, "temps": self.temps,
            "hardware": self.hardware, "sockets": self.sockets, "containers": self.containers,
        }


# ---------------------------------------------------------------------------
# Linux / macOS / BSD
# ---------------------------------------------------------------------------

def parse_unix(outputs: dict) -> OSInventory:
    inv = OSInventory()
    uname = (outputs.get("uname") or "").strip()
    sysname, kernel = "", ""
    if uname and not uname.startswith("__error__"):
        parts = uname.split()
        sysname, kernel = (parts[0], parts[1] if len(parts) > 1 else "")
    inv.kernel = kernel
    inv.family = {"Linux": "linux", "Darwin": "macos"}.get(
        sysname, "bsd" if sysname in ("FreeBSD", "OpenBSD", "NetBSD") else "unknown")

    osr = outputs.get("os_release") or ""
    pretty = ""
    for line in osr.splitlines():
        m = re.match(r'(PRETTY_NAME|NAME)="?(.*?)"?$', line.strip())
        if m and not pretty:
            pretty = m.group(2)
    sw = outputs.get("sw_vers") or ""
    if sw and "__error__" not in sw:
        bits = [l.split(":", 1)[1].strip() for l in sw.splitlines() if ":" in l]
        if bits:
            pretty = " ".join(bits)
    inv.os_name = pretty or sysname

    for line in (outputs.get("packages") or "").splitlines():
        m = re.match(r"^([\w+.:~-]+)\s+([\w.:~+-]+)$", line.strip())
        if m:
            inv.packages.append({"name": m.group(1), "version": m.group(2)})

    for line in (outputs.get("users") or "").splitlines():
        parts = line.split("|")
        if len(parts) == 3:
            inv.users.append({"name": parts[0], "uid": parts[1], "shell": parts[2]})

    for line in (outputs.get("groups") or "").splitlines():
        inv.groups.append(line.split(":")[0])

    inv.empty_pw = [l.strip() for l in (outputs.get("empty_pw") or "").splitlines() if l.strip()]

    for line in (outputs.get("sshd_config") or "").splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^#?([A-Za-z]+)\s+(.+)$", line)
        if m:
            inv.config[m.group(1).lower()] = m.group(2).strip().lower()

    fwd = (outputs.get("sysctl") or "").strip()
    if fwd and not fwd.startswith("__error__"):
        inv.config["ip_forward"] = fwd

    svc = outputs.get("services") or ""
    for line in svc.splitlines():
        m = re.match(r"^([\w.@-]+)\s+enabled", line.strip())
        if m:
            inv.services.append(m.group(1))

    inv.pending = parse_pending(outputs.get("updates"))
    inv.disks = parse_disks(outputs.get("lsblk"), outputs.get("smart"))
    inv.temps = parse_temps(outputs.get("temps"))
    inv.hardware = parse_hardware(outputs.get("cpu"), outputs.get("meminfo"),
                                  outputs.get("uptime"), outputs.get("reboot_required"),
                                  outputs.get("sudo_check"))
    inv.sockets = parse_sockets(outputs.get("sockets"))
    inv.containers = parse_containers(outputs.get("docker"))

    inv.raw = outputs
    return inv


# ---------------------------------------------------------------------------
# Disks / SMART / temperatures / hardware
# ---------------------------------------------------------------------------

_ATA_ATTR_RE = re.compile(
    r"^\s*(\d+)\s+(\S+)\s+0x[0-9a-fA-F]+\s+(\d+)\s+(\d+)\s+(\d+)\s+(Pre-?fail|Old_age)\s+(\S+)\s+(\S+)\s+(.+?)\s*$")


def _first_int(s) -> int | None:
    m = re.search(r"\d+", str(s))
    return int(m.group(0)) if m else None


def parse_smart(text: str) -> list[dict]:
    """Parse the `smart` command output (DISK sections, ATA attribute table or
    NVMe key/value block) into per-disk dicts."""
    disks: list[dict] = []
    cur: dict | None = None
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("DISK "):
            cur = {"name": s[5:].strip(), "attrs": [], "smart": False, "health": "unknown"}
            disks.append(cur)
            continue
        if cur is None or not s:
            continue
        if m := re.match(r"(?:Device Model|Model Number|Product)\s*:\s*(.+)", s, re.I):
            cur["model"] = m.group(1).strip()
        elif m := re.match(r"Serial Number\s*:\s*(.+)", s, re.I):
            cur["serial"] = m.group(1).strip()
        elif m := re.match(r"Firmware Version\s*:\s*(.+)", s, re.I):
            cur["firmware"] = m.group(1).strip()
        elif m := re.search(r"self-assessment test result\s*:\s*(\S+)", s, re.I):
            cur["health"] = m.group(1).upper()
        elif "SMART support is: Enabled" in s:
            cur["smartcap"] = True
        elif m := re.match(r"critical warning:?\s+0x([0-9a-fA-F]+)", s, re.I):
            cur["critical_warning"] = int(m.group(1), 16)
        elif m := re.match(r"temperature:?\s+(\d+)\s*c(?:elsius)?\b", s, re.I):
            cur["temp_c"] = int(m.group(1))
        elif m := re.match(r"available spare:?\s+(\d+)%", s, re.I):
            cur["available_spare_pct"] = int(m.group(1))
        elif m := re.match(r"percentage used:?\s+(\d+)%", s, re.I):
            cur["wear_pct"] = int(m.group(1))
        elif m := re.match(r"power on hours:?\s+([\d,]+)", s, re.I):
            cur["power_on_hours"] = int(m.group(1).replace(",", ""))
        elif m := re.match(r"media(?: and data)?(?: integrity)? errors:?\s+([\d,]+)", s, re.I):
            cur["media_errors"] = int(m.group(1).replace(",", ""))
        elif m := _ATA_ATTR_RE.match(s):
            raw = m.group(9)
            attr = {"id": int(m.group(1)), "name": m.group(2),
                    "value": int(m.group(3)), "worst": int(m.group(4)),
                    "thresh": int(m.group(5)),
                    "type": "Prefail" if m.group(6).lower().startswith("pre") else "Old_age",
                    "failed": "" if m.group(8) == "-" else m.group(8),
                    "raw": raw, "raw_i": _first_int(raw)}
            cur["attrs"].append(attr)
            cur["smart"] = True
        elif m := re.match(r"SMART/Health Information", s, re.I):
            cur["smart"] = True
            cur.setdefault("health", "PASSED")
    # post-process ATA attributes
    for d in disks:
        if not d.get("smart") and d.get("smartcap"):
            d["smart"] = True
        if d.get("health") == "unknown" and d.get("critical_warning") is not None:
            d["health"] = "FAILED" if d["critical_warning"] else "PASSED"
        for a in d.get("attrs", []):
            if a["name"].startswith("Temperature") and a["raw_i"] and a["raw_i"] < 128:
                d.setdefault("temp_c", a["raw_i"])
            elif a["name"] == "Power_On_Hours" and a["raw_i"] is not None:
                d.setdefault("power_on_hours", a["raw_i"])
            if a["type"] == "Prefail" and (a["failed"] or
                                           (a["thresh"] and a["value"] < a["thresh"])):
                d["health"] = "FAILED"
    return disks


def parse_lsblk(text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        tok = line.split()
        if len(tok) < 3:
            continue
        name, size, rota = tok[0], tok[2], tok[-1]
        # columns: NAME TYPE SIZE [MODEL...] [SERIAL] ROTA — serial never has spaces
        serial = tok[-2] if len(tok) >= 5 else ""
        model = " ".join(tok[3:-2]) if len(tok) >= 5 else ""
        out.append({"name": f"/dev/{name}", "size": size, "rota": rota == "1",
                    "model": model.strip(), "serial": serial})
    return out


def parse_disks(lsblk_text: str | None, smart_text: str | None) -> list[dict]:
    by_name: dict[str, dict] = {}
    for d in parse_lsblk(lsblk_text or ""):
        by_name[d["name"]] = d
    for sd in parse_smart(smart_text or ""):
        d = by_name.setdefault(sd["name"], {"name": sd["name"]})
        d.update({k: v for k, v in sd.items() if k != "name"})
    return list(by_name.values())


def parse_temps(text: str) -> list[dict]:
    out: list[dict] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        parts = line.strip().split("|")
        if len(parts) == 3:
            first, label, milli = parts
        elif len(parts) == 2:                      # TZ lines have no label
            first, label, milli = parts[0], "", parts[1]
        else:
            continue
        kind, _, chip = first.partition(" ")       # "HW coretemp" -> kind + chip name
        label = label.strip() or chip.strip()
        try:
            c = round(int(milli.strip()) / 1000.0, 1)
        except ValueError:
            continue
        if not (-10 <= c <= 125):
            continue
        name = label if kind == "HW" else f"thermal:{label or 'zone'}"
        if not name or name in seen:
            continue
        seen.add(name)
        out.append({"name": name, "c": c})
    out.sort(key=lambda t: -t["c"])
    return out


def parse_hardware(cpu_txt, mem_txt, uptime_txt, reboot_txt, sudo_txt) -> dict:
    hw: dict = {}
    for line in (cpu_txt or "").splitlines():
        s = line.strip()
        if m := re.match(r"Model name[:\s]+(.+)", s):
            hw["cpu_model"] = m.group(1).strip()
        elif m := re.match(r"CPU\(s\)[:\s]+(\d+)", s):
            hw["threads"] = int(m.group(1))
        elif m := re.match(r"CORES\s+(\d+)", s):
            hw["cores"] = int(m.group(1))
        elif m := re.match(r"Architecture[:\s]+(\S+)", s):
            hw["arch"] = m.group(1)
        elif m := re.match(r"model name\s*:\s*(.+)", s):
            hw.setdefault("cpu_model", m.group(1).strip())
        elif re.fullmatch(r"[a-z0-9_]+", s) and s not in ("true",):
            hw.setdefault("arch", s)
    for line in (mem_txt or "").splitlines():
        if m := re.match(r"(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+(\d+)\s*kB", line):
            hw[{"MemTotal": "ram_mb", "MemAvailable": "ram_available_mb",
                "SwapTotal": "swap_total_mb", "SwapFree": "swap_free_mb"}[m.group(1)]] = \
                int(m.group(2)) // 1024
    m = re.match(r"(\d+)", (uptime_txt or "").strip())
    if m:
        hw["uptime_sec"] = int(float(m.group(1)))
    for line in (reboot_txt or "").splitlines():
        s = line.strip()
        if s.startswith("REBOOT_REQ"):
            hw["reboot_required"] = s[len("REBOOT_REQ"):].strip() or "yes"
        elif s and not s.startswith("__error__") and re.match(r"\d+\.\d+", s):
            hw["running_kernel"] = s
    sudo_txt = sudo_txt or ""
    for line in sudo_txt.splitlines():
        if m := re.match(r"USER\s+(\S+)", line.strip()):
            hw["user"] = m.group(1)
    if "a password is required" not in sudo_txt and ("may run:" in sudo_txt or "ALL" in sudo_txt):
        hw["sudo_nopw"] = True
        # distinguish unrestricted root access from a narrow allow-list (e.g. smartctl only)
        restricted = bool(re.search(r"NOPASSWD:\s*(?!ALL)\S", sudo_txt)) and \
            not re.search(r"\(ALL\)\s*(ALL|NOPASSWD:\s*ALL)", sudo_txt)
        hw["sudo_scope"] = "restricted" if restricted else "full"
    return hw


def parse_sockets(text: str) -> list[str]:
    out: list[str] = []
    for line in (text or "").splitlines():
        tok = line.split()
        if len(tok) >= 4 and tok[0] in ("tcp", "udp", "tcp6", "udp6"):
            local = next((t for t in tok if ":" in t), "")
            if local:
                out.append(f"{tok[0]} {local}")
    return out[:80]


def parse_containers(text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        parts = line.split("|")
        if len(parts) == 3:
            out.append({"name": parts[0], "image": parts[1], "status": parts[2]})
    return out


# ---------------------------------------------------------------------------
# Pending OS updates (package-manager based, same technique as CrossBench)
# ---------------------------------------------------------------------------

def parse_pending(text: str) -> dict:
    """Parse the `updates` command output ("PM:<pm>" marker + pm-native lines)."""
    pm, pkgs = "", []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("PM:"):
            pm = line[3:].strip()
            continue
        if not pm or line.startswith("__error__"):
            continue
        m: re.Match | None = None
        entry: dict | None = None
        if pm == "apt" and (m := re.match(
                r"^(\S+?)\/\S+\s+(\S+)\s+\S+\s+\[upgradable from:\s*(.+?)\]", line)):
            entry = {"name": m.group(1), "from": m.group(3), "to": m.group(2)}
        elif pm in ("dnf", "yum") and (m := re.match(r"^(\S+\.\S+)\s+(\S+)\s+\S+$", line)):
            entry = {"name": m.group(1), "from": "", "to": m.group(2)}
        elif pm == "zypper" and (m := re.match(
                r"\|\s*v\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|.*?->\s*\|\s*([^|]+?)\s*\|", line)):
            entry = {"name": m.group(1), "from": m.group(2), "to": m.group(3)}
        elif pm == "pacman" and (m := re.match(r"^(\S+)\s+(\S+)\s*(?:->\s+(\S+))?$", line)):
            entry = {"name": m.group(1), "from": m.group(2), "to": m.group(3) or m.group(2)}
        elif pm == "apk" and (m := re.match(r"^(\S+)\s+(\S+)\s*<\s*(\S+)$", line)):
            entry = {"name": m.group(1), "from": m.group(2), "to": m.group(3)}
        elif pm == "opkg" and (m := re.match(r"^(\S+)\s+-\s+(\S+)\s+-\s+(\S+)$", line)):
            entry = {"name": m.group(1), "from": m.group(2), "to": m.group(3)}
        elif pm == "pkg" and (m := re.match(r"^(\S+)\s+(\S+)\s+<\s+(\S+)", line)):
            entry = {"name": m.group(1), "from": m.group(2), "to": m.group(3)}
        if entry:
            entry["security"] = "security" in line.lower()
            pkgs.append(entry)
    return {
        "pm": pm or "none",
        "count": len(pkgs),
        "security": sum(1 for p in pkgs if p["security"]),
        "sample": pkgs[:30],
    }


# ---------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------

def parse_windows(payload: dict) -> OSInventory:
    inv = OSInventory(family="windows")
    osd = payload.get("os") or {}
    inv.caption = osd.get("caption") or ""
    inv.os_name = inv.caption.strip()
    inv.raw = payload
    inv.hotfixes = [h.get("id", "") for h in payload.get("hotfixes") or [] if h.get("id")]
    inv.users = [u for u in payload.get("users") or [] if isinstance(u, dict)]
    inv.software = [s for s in payload.get("software") or [] if isinstance(s, dict) and s.get("name")]
    inv.services = [s.get("name", "") for s in payload.get("services") or [] if s.get("name")]
    inv.groups = [str(a) for a in payload.get("admins") or []]
    inv.config = payload.get("config") or {}

    cpus = payload.get("cpu") or []
    inv.hardware = {
        "cpu_model": (cpus[0].get("name") or "").strip() if cpus else "",
        "cores": sum(int(c.get("logical") or 0) for c in cpus),
        "ram_mb": int(payload.get("ram_mb") or 0),
    }
    rel_by_num = {r.get("number"): r for r in payload.get("reliability") or []}
    for d in payload.get("disks") or []:
        r = rel_by_num.get(d.get("number")) or {}
        disk = {"name": f"disk{d.get('number', '')}", "model": d.get("name") or "",
                "serial": str(d.get("serial") or "").strip(),
                "size": f"{d.get('size_gb', '')}G", "rota": d.get("media") == "HDD",
                "media": d.get("media") or "", "bus": d.get("bus") or "",
                "smart": bool(r), "health": "unknown"}
        if r:
            disk.update({"temp_c": r.get("temp"), "power_on_hours": r.get("poweron"),
                         "attrs": [a for a in (
                             {"name": "Reallocated_Sector_Ct", "raw_i": r.get("realloc") or 0,
                              "type": "Old_age", "failed": "", "value": 100, "worst": 100,
                              "thresh": 0, "id": 5},
                             {"name": "Current_Pending_Sector", "raw_i": r.get("pending") or 0,
                              "type": "Old_age", "failed": "", "value": 100, "worst": 100,
                              "thresh": 0, "id": 197},
                         ) if a["raw_i"]]})
            disk["health"] = "PASSED"
        inv.disks.append(disk)
    if inv.disks and not any(d.get("smart") for d in inv.disks):
        inv.hardware["smart_no_admin"] = True
    return inv


# ---------------------------------------------------------------------------
# Signature evaluation ("os" detection type)
# ---------------------------------------------------------------------------

def _pkg(inv: OSInventory, name: str) -> list[dict]:
    rx = re.compile(name, re.I) if any(c in name for c in "^$*[]\\") else None
    out = []
    for p in inv.packages:
        if rx:
            if rx.search(p["name"]):
                out.append(p)
        elif p["name"].lower() == name.lower():
            out.append(p)
    return out


def evaluate_os_plugins(plugins: list[dict], inv: OSInventory) -> list[tuple[dict, str]]:
    """Return [(plugin, evidence)] for every matching OS-based signature."""
    results: list[tuple[dict, str]] = []
    spec_label = f"{inv.os_name or inv.caption} kernel={inv.kernel or 'n/a'}"

    for plugin in plugins:
        det = plugin["detection"]
        check = det.get("check")
        try:
            if check == "eol":
                if re.search(det["caption_regex"], f"{inv.caption} {inv.os_name}", re.I):
                    results.append((plugin, f"detected end-of-life OS: {spec_label}"))

            elif check == "package":
                for p in _pkg(inv, det["name"]):
                    v = p["version"]
                    if det.get("below") and cmp_versions(v, det["below"]) >= 0:
                        continue
                    if det.get("above") and cmp_versions(v, det["above"]) <= 0:
                        continue
                    results.append((plugin, f"package {p['name']} version {v}"))

            elif check == "kernel":
                k = inv.kernel
                if k and (not det.get("below") or cmp_versions(k, det["below"]) < 0) \
                        and (not det.get("above") or cmp_versions(k, det["above"]) > 0):
                    results.append((plugin, f"kernel {k}"))

            elif check == "kb_missing":
                if inv.family == "windows" and re.search(det.get("gate", ""), inv.caption, re.I):
                    if not any(kb.upper() in [h.upper() for h in inv.hotfixes]
                               for kb in det["kbs"]):
                        results.append((plugin,
                                        f"none of {', '.join(det['kbs'])} found among "
                                        f"{len(inv.hotfixes)} installed hotfixes"))

            elif check == "kb_lag":
                nums = [int(m.group(1)) for h in inv.hotfixes
                        if (m := re.match(r"KB(\d+)", h, re.I))]
                if nums and max(nums) < det["min_kb"]:
                    results.append((plugin,
                                    f"latest installed update is KB{max(nums)} (< KB{det['min_kb']}) "
                                    f"— no Windows Update applied for years"))

            elif check == "smart_sectors":
                names = set(det.get("attrs", ["Reallocated_Sector_Ct",
                                              "Current_Pending_Sector",
                                              "Offline_Uncorrectable"]))
                for d in inv.disks:
                    bad = [f"{a['name']}={a['raw']}" for a in d.get("attrs", [])
                           if a["name"] in names and (a.get("raw_i") or 0) > 0]
                    if bad:
                        results.append((plugin, _disk_label(d) + ": " + ", ".join(bad)))

            elif check == "smart_prefail":
                for d in inv.disks:
                    failing = [f"{a['name']} (current {a['value']} < threshold {a['thresh']})"
                               for a in d.get("attrs", [])
                               if a["type"] == "Prefail" and (a["failed"] or
                                  (a["thresh"] and a["value"] < a["thresh"]))]
                    if failing or d.get("critical_warning"):
                        ev = _disk_label(d) + ": " + (", ".join(failing) or
                                                      f"NVMe critical warning 0x{d['critical_warning']:02x}")
                        results.append((plugin, ev))

            elif check == "ssd_wear":
                for d in inv.disks:
                    if (d.get("wear_pct") or 0) >= det.get("min", 80):
                        results.append((plugin,
                                        f"{_disk_label(d)}: {d['wear_pct']}% of rated endurance used"))
                    elif (d.get("available_spare_pct") is not None
                          and d["available_spare_pct"] <= det.get("max_spare", 10)):
                        results.append((plugin,
                                        f"{_disk_label(d)}: NVMe available spare down to "
                                        f"{d['available_spare_pct']}%"))

            elif check == "disk_temp":
                for d in inv.disks:
                    if (d.get("temp_c") or 0) >= det.get("min", 50):
                        results.append((plugin,
                                        f"{_disk_label(d)}: {d['temp_c']} °C (threshold "
                                        f"{det.get('min', 50)} °C)"))

            elif check == "smart_missing":
                virtual = ("qemu", "virtio", "vbox", "virtual", "vmware", "xen", "terastation")
                real = [d for d in inv.disks
                        if not any(v in str(d.get("model", "")).lower() or
                                   v in str(d.get("name", "")).lower() for v in virtual)]
                if real and all(not d.get("smart") for d in real):
                    if inv.family == "windows":
                        ev = (f"{len(inv.disks)} physical disk(s) detected but no SMART/reliability "
                              "counters — Get-StorageReliabilityCounter needs an admin session; "
                              "audit with an admin credential to see disk health")
                    else:
                        ev = (f"{len(inv.disks)} physical disk(s) detected but no SMART data — "
                              "install smartmontools on the target and give the audit user sudo "
                              "(e.g. NOPASSWD /usr/sbin/smartctl), or use a root credential")
                    results.append((plugin, ev))

            elif check and check.startswith("config_"):
                ev = _eval_config(check[len("config_"):], inv)
                if ev:
                    results.append((plugin, ev))
        except Exception:
            continue
    return results


def _disk_label(d: dict) -> str:
    bits = [d.get("name", "?")]
    if d.get("model"):
        bits.append(str(d["model"]))
    if d.get("size"):
        bits.append(str(d["size"]))
    if d.get("power_on_hours"):
        bits.append(f"{d['power_on_hours']}h power-on")
    return " ".join(str(b) for b in bits)


def _eval_config(key: str, inv: OSInventory) -> str | None:
    cfg = inv.config
    if key == "uac_off" and inv.family == "windows":
        if cfg.get("uac") in (0, False, "0"):
            return "registry EnableLUA = 0 (User Account Control disabled)"
    elif key == "fw_off" and inv.family == "windows":
        off = [f.get("name") for f in cfg.get("firewall", []) if f.get("enabled") in (False, "False", 0)]
        if off:
            return f"Windows Firewall disabled on profile(s): {', '.join(off)}"
    elif key == "smb1_on" and inv.family == "windows":
        if cfg.get("smb1") is True:
            return "SMBv1 server enabled (Get-SmbServerConfiguration Smb1Protocol=True)"
    elif key == "rdp_on" and inv.family == "windows":
        if cfg.get("rdp") in (0, False):
            return "Terminal Server active (fDenyTSConnections=0)"
    elif key == "admin_on" and inv.family == "windows":
        if cfg.get("admin_enabled") is True:
            return "built-in Administrator account (SID *-500) is enabled"
    elif key == "ssh_root":
        if cfg.get("permitrootlogin") == "yes":
            return "sshd PermitRootLogin yes"
    elif key == "ssh_pwauth":
        if cfg.get("passwordauthentication") == "yes":
            return "sshd PasswordAuthentication yes (password-based SSH allowed)"
    elif key == "ssh_emptypw":
        if cfg.get("permitemptypasswords") == "yes":
            return "sshd PermitEmptyPasswords yes"
    elif key == "ipfwd":
        if cfg.get("ip_forward") == "1" and inv.family == "linux":
            return "net.ipv4.ip_forward=1 (host routes packets; verify intended)"
    elif key == "empty_pw":
        if inv.empty_pw:
            return "accounts with empty password hash: " + ", ".join(inv.empty_pw[:10])
    elif key == "reboot":
        if inv.hardware.get("reboot_required"):
            k = inv.hardware.get("running_kernel")
            return (f"reboot required: updates installed on disk but not running "
                    f"({'kernel ' + k if k else 'flag /run/reboot-required present'})")
    elif key == "sudo_nopw":
        if (inv.hardware.get("sudo_nopw") and inv.hardware.get("user") != "root"
                and inv.hardware.get("sudo_scope", "full") == "full"):
            return ("scan user has unrestricted passwordless sudo (sudo -n -l: ALL) — the SSH "
                    "key alone grants full root on this host")
    return None


def credential_matches(cred: dict, host) -> bool:
    """host may be a hostname/IP or a set of aliases (target + resolved IP + PTR name)."""
    pattern = (cred.get("host_pattern") or "").strip()
    if not pattern:
        return True
    names = {host} if isinstance(host, str) else set(host)
    pats = [p.strip() for p in pattern.split(",") if p.strip()]
    # match pattern against every alias, and also the reverse way
    # (pattern 'webserver.local' matches when the target is its IP and vice versa)
    return any(fnmatch.fnmatch(n, p) or fnmatch.fnmatch(p, n)
               for n in names for p in pats + list(cred.get("ips") or []))


def host_aliases(host: str) -> set[str]:
    """Names a credential pattern could match this target under: literal, IP, PTR."""
    import socket
    names = {host}
    try:
        ip = socket.gethostbyname(host)
        names.add(ip)
        try:
            names.add(socket.gethostbyaddr(ip)[0])
        except OSError:
            pass
    except OSError:
        pass
    return names
