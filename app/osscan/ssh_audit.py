"""SSH-based audit for Linux/macOS/BSD targets (read-only commands only)."""
from __future__ import annotations

import io

import paramiko

# disks for SMART: real block devices only (skip zvols, dm, loops, cdroms...)
_DISK_FILTER = '$2=="disk" && $1 !~ /^(zd|dm-|loop|sr|nbd|zram|zloop|md)/'

_SMART_ONE = (
    'echo "DISK /dev/$d"; '
    "$SUDO smartctl -iH /dev/$d 2>/dev/null | "
    "grep -Ei 'model|serial number|firmware version|self-assessment|SMART support|could not open|open failed|no such' ; "
    "$SUDO smartctl -A /dev/$d 2>/dev/null | head -64"
)

COMMANDS: dict[str, str] = {
    "uname": "uname -srm 2>/dev/null",
    "os_release": "cat /etc/os-release 2>/dev/null",
    "sw_vers": "sw_vers 2>/dev/null; true",
    "packages": (
        "dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null || "
        "rpm -qa --queryformat '%{NAME} %{VERSION}-%{RELEASE}\\n' 2>/dev/null || "
        "pkg_info 2>/dev/null | awk '/^[a-z]/{print $1, $2}' || true"
    ),
    "users": "awk -F: '($3>=1000 || $3==0){print $1\"|\"$3\"|\"$7}' /etc/passwd 2>/dev/null",
    "groups": "awk -F: '($1==\"sudo\"||$1==\"wheel\"||$1==\"admin\"||$3==0){print $1\":\"$4}' /etc/group 2>/dev/null",
    "empty_pw": "awk -F: '($2==\"\"){print $1}' /etc/shadow 2>/dev/null; true",
    "sshd_config": (
        "sshd -T 2>/dev/null | egrep -i '^(permitrootlogin|passwordauthentication|"
        "x11forwarding|permitemptypasswords) ' || "
        "grep -Ei '^#?(PermitRootLogin|PasswordAuthentication|X11Forwarding|PermitEmptyPasswords)' "
        "/etc/ssh/sshd_config 2>/dev/null; true"
    ),
    "services": "systemctl list-unit-files --state=enabled --no-pager --full 2>/dev/null | head -80; true",
    "sysctl": "sysctl -n net.ipv4.ip_forward 2>/dev/null || sysctl -n net.inet.ip.forwarding 2>/dev/null; true",
    "logged_in": "who 2>/dev/null; true",
    "updates": (
        # pending OS updates, pm-native (technique ported from CrossBench updates.js);
        # uses cached package lists only — never runs apt/dnf update, safe unprivileged
        "if command -v apt >/dev/null 2>&1; then echo 'PM:apt'; apt list --upgradable 2>/dev/null | tail -n +2; "
        "elif command -v dnf >/dev/null 2>&1; then echo 'PM:dnf'; dnf check-update -q 2>/dev/null || true; "
        "elif command -v yum >/dev/null 2>&1; then echo 'PM:yum'; yum check-update -q 2>/dev/null || true; "
        "elif command -v zypper >/dev/null 2>&1; then echo 'PM:zypper'; zypper --non-interactive -q lu 2>/dev/null | grep -- '->' || true; "
        "elif command -v checkupdates >/dev/null 2>&1; then echo 'PM:pacman'; checkupdates 2>/dev/null || true; "
        "elif command -v apk >/dev/null 2>&1; then echo 'PM:apk'; apk version -l '<' 2>/dev/null | tail -n +2; "
        "elif command -v opkg >/dev/null 2>&1; then echo 'PM:opkg'; opkg list-upgradable 2>/dev/null || true; "
        "elif command -v pkg >/dev/null 2>&1; then echo 'PM:pkg'; pkg version -v -l '<' 2>/dev/null | grep '<' || true; "
        "else echo 'PM:none'; fi"
    ),
    # --- hardware / SMART / temps (new) -------------------------------------
    "smart": (
        "SUDO=; if command -v smartctl >/dev/null 2>&1; then "
        "if sudo -n \"$(command -v smartctl)\" --version >/dev/null 2>&1; then SUDO='sudo -n'; fi; fi; "
        "if command -v lsblk >/dev/null 2>&1; then "
        f"for d in $(lsblk -dn -o NAME,TYPE 2>/dev/null | awk '{_DISK_FILTER}' | awk '{{print $1}}'); do {_SMART_ONE}; done; "
        "elif command -v geom >/dev/null 2>&1; then "
        "for d in $(geom disk list 2>/dev/null | awk '/^Geom name:/{print $3}'); do "
        'echo "DISK /dev/$d"; $SUDO smartctl -iH /dev/$d 2>/dev/null | '
        "grep -Ei 'model|serial|firmware|self-assessment'; "
        "$SUDO smartctl -A /dev/$d 2>/dev/null | head -64; done; fi; true"
    ),
    "lsblk": ("lsblk -dn -o NAME,TYPE,SIZE,MODEL,SERIAL,ROTA 2>/dev/null | "
              f"awk '{_DISK_FILTER}'; true"),
    "temps": (
        "for d in /sys/class/hwmon/*; do [ -d \"$d\" ] || continue; nm=$(cat \"$d/name\" 2>/dev/null); "
        "for t in \"$d\"/temp*_input; do [ -f \"$t\" ] || continue; v=$(cat \"$t\" 2>/dev/null); "
        "lbl=$(cat \"${t%_input}_label\" 2>/dev/null); [ -n \"$v\" ] && echo \"HW $nm|${lbl:-$(basename \"${t%_input}\")}|$v\"; "
        "done; done 2>/dev/null | head -50; "
        "for z in /sys/class/thermal/thermal_zone*; do [ -f \"$z/temp\" ] && "
        "echo \"TZ $(cat \"$z/type\" 2>/dev/null)|$(cat \"$z/temp\")\"; done 2>/dev/null | head -20; true"
    ),
    "cpu": (
        "lscpu 2>/dev/null | grep -E '^(Architecture|Model name|CPU\\(s\\):|Thread\\(s\\) per core|"
        "Core\\(s\\) per socket|Socket\\(s\\))'; "
        "grep -m1 'model name' /proc/cpuinfo 2>/dev/null; "
        "echo \"CORES $(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 0)\"; uname -m 2>/dev/null"
    ),
    "meminfo": "grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null; true",
    "df": ("df -kP -x tmpfs -x devtmpfs -x squashfs -x overlay -x iso9660 2>/dev/null | head -25 || "
           "df -k 2>/dev/null | head -25; true"),
    "sockets": ("ss -tulnH 2>/dev/null | head -80 || netstat -tuln 2>/dev/null | tail -n +3 | head -80; true"),
    "uptime": "cat /proc/uptime 2>/dev/null || sysctl -n kern.boottime 2>/dev/null; true",
    "reboot_required": (
        "[ -f /run/reboot-required ] && echo \"REBOOT_REQ $(head -1 /run/reboot-required 2>/dev/null)\"; "
        "uname -r 2>/dev/null; true"
    ),
    "sudo_check": "echo \"USER $(id -un 2>/dev/null)\"; sudo -n -l 2>&1 | head -12",
    "docker": "docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null | head -40; true",
}


def _connect(cred: dict, timeout: int) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.WarningPolicy())
    kwargs: dict = {"hostname": cred["host"], "port": int(cred.get("port", 22)),
                    "username": cred["username"], "timeout": timeout,
                    "allow_agent": False, "look_for_keys": False}
    auth = cred.get("auth", {})
    if auth.get("private_key"):
        key = None
        for loader in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
            try:
                key = loader.from_private_key(io.StringIO(auth["private_key"]))
                break
            except Exception:
                continue
        if key is None:
            raise ValueError("could not parse private key")
        kwargs["pkey"] = key
    else:
        kwargs["password"] = auth.get("password", "")
    client.connect(**kwargs)
    return client


def connect(cred: dict, timeout: int = 10) -> paramiko.SSHClient:
    """Public alias used by the live monitor (persistent connections)."""
    return _connect(cred, timeout)


def run_ssh_audit(cred: dict, timeout: int = 12) -> dict:
    """Execute the read-only COMMANDS set; returns {cmd_name: stdout}."""
    client = _connect(cred, timeout)
    outputs: dict[str, str] = {}
    try:
        for name, cmd in COMMANDS.items():
            try:
                _, out, _err = client.exec_command(cmd, timeout=timeout)
                outputs[name] = out.read().decode("utf-8", "replace")
            except Exception as exc:
                outputs[name] = f"__error__: {exc}"
    finally:
        client.close()
    return outputs


def ssh_connection_test(cred: dict) -> dict:
    client = _connect(cred, 10)
    try:
        _, out, _ = client.exec_command("uname -a", timeout=10)
        return {"ok": True, "uname": out.read().decode("utf-8", "replace").strip()}
    finally:
        client.close()
