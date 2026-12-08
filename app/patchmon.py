"""Patch status tracking for monitored systems (OS + Docker).

Read side (safe, runs automatically): per-system package-manager pending
updates, security-update counts, reboot-required flag, docker engine version
and image inventory with Docker Hub update checks.

Write side (owner-triggered only, via the Patches UI): ``install`` runs the
distro package upgrade over SSH, ``pull`` re-pulls images with available
updates. Every job is recorded in ``system_patches`` (state, message, output
tail) and confirmed in the browser before it starts. Reboots are never
performed automatically.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import urllib.request

from app import infra

log = logging.getLogger("sentry.patchmon")

# ---------------------------------------------------------------------------
# host-side sampler (POSIX sh). Read-only except `apt-get update` (package
# index refresh — metadata only, installs nothing).
# ---------------------------------------------------------------------------
PATCH_SAMPLER = r"""
PM=none
command -v apt-get >/dev/null 2>&1 && PM=apt
[ "$PM" = none ] && command -v dnf >/dev/null 2>&1 && PM=dnf
[ "$PM" = none ] && command -v yum >/dev/null 2>&1 && PM=yum
[ "$PM" = none ] && command -v zypper >/dev/null 2>&1 && PM=zypper
[ "$PM" = none ] && command -v pacman >/dev/null 2>&1 && PM=pacman
[ "$PM" = none ] && command -v apk >/dev/null 2>&1 && PM=apk
echo "PM $PM"

if [ "$PM" = apt ]; then
  apt-get update -qq >/dev/null 2>&1 || true
  apt list --upgradable 2>/dev/null | tail -n +2 | while read -r L; do
    [ -z "$L" ] && continue
    NAME=${L%%/*}; REST=${L#*/}
    # REST = "<suite> <new version> <arch> [upgradable from: <old version>]"
    TO=$(printf '%s' "$REST" | awk '{print $2}')
    FROM=""
    case "$REST" in *upgradable*) FROM=$(printf '%s' "$REST" | sed 's/.*upgradable from: //; s/\].*//') ;; esac
    SECFLAG=no
    apt-cache policy "$NAME" 2>/dev/null | grep -qi security && SECFLAG=yes
    echo "UP|$NAME|$FROM|$TO|$SECFLAG"
  done
elif [ "$PM" = dnf ] || [ "$PM" = yum ]; then
  $PM check-update -q 2>/dev/null | tail -n +2 | while read -r NA VER REPO; do
    [ -z "$NA" ] && continue
    echo "UP|$NA||$VER|$REPO"
  done
  if [ "$PM" = dnf ] && command -v dnf >/dev/null 2>&1; then
    S=$(dnf updateinfo list security 2>/dev/null | grep -c '^Security' || true)
    echo "SEC $S"
  fi
elif [ "$PM" = zypper ]; then
  zypper --non-interactive -q lu 2>/dev/null | grep -- '-->' | while read -r L; do
    echo "UP|$(printf '%s' "$L" | sed 's/|/\ /g' | awk '{print $1}')||$(printf '%s' "$L" | sed -n 's/.*-> \([^ |]*\).*/\1/p')|"
  done
elif [ "$PM" = pacman ]; then
  checkupdates 2>/dev/null | while read -r NAME OLD ARROW NEW; do
    [ -z "$NAME" ] && continue
    echo "UP|$NAME|$OLD|$NEW|"
  done
elif [ "$PM" = apk ]; then
  apk version -l '<' 2>/dev/null | while read -r L; do
    echo "UP|$(printf '%s' "$L" | sed 's/[<()>]//g' | awk '{print $1, $2, $3}' | awk '{print $1 "|" $2 "|" $3 "|"}')|"
  done
fi

RR=no; RRTXT=""
if [ -f /run/reboot-required ]; then
  RR=yes; RRTXT=$(head -c 200 /run/reboot-required | tr '\n' ' ')
elif [ -d /boot ]; then
  LK=$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's/.*vmlinuz-//' | sort -V | tail -1)
  RK=$(uname -r)
  if [ -n "$LK" ] && [ "$LK" != "$RK" ]; then RR=yes; RRTXT="kernel $RK running, $LK installed"; fi
fi
echo "REBOOT|$RR|$RRTXT"

if command -v docker >/dev/null 2>&1; then
  DV=$(docker info --format '{{.ServerVersion}}' 2>/dev/null)
  if [ -n "$DV" ]; then
    echo "DKSTATE up"
    echo "DKVER $DV"
    docker images --digests --format '{{.Repository}}:{{.Tag}}|{{.Digest}}|{{.ID}}|{{.CreatedAt}}' 2>/dev/null | head -40 | sed 's/^/DKIMG /'
  else
    E=$(docker info 2>&1)
    case "$E" in *ermission*|*denied*) echo "DKSTATE noperm";; *) echo "DKSTATE down";; esac
  fi
else
  echo "DKSTATE absent"
fi

if [ "$PM" = apt ]; then
  DE=$(apt list --upgradable 2>/dev/null | tail -n +2 | grep -ciE '^(docker|docker\.io|docker-ce|moby|podman|containerd)/' || true)
  echo "DKENG $DE"
fi
true
"""

# distro upgrade commands for the install job (owner-triggered; sudo -n so a
# missing passwordless-sudo config fails fast with a clear message)
INSTALL_CMDS = {
    "apt": ("sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get "
            "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -y upgrade"),
    "dnf": "sudo -n dnf -y --refresh upgrade",
    "yum": "sudo -n yum -y update",
    "zypper": "sudo -n zypper --non-interactive update",
    "pacman": "sudo -n pacman -Syu --noconfirm",
    "apk": "sudo -n apk upgrade",
}

MAX_OUTPUT = 6000          # tail of job output kept in the DB
MAX_IMAGES = 25            # registry checks per host per cycle
HUB_TIMEOUT = 6


def parse_patch_output(out: str) -> dict:
    """PATCH_SAMPLER output -> patch dict. Never raises on garbage input."""
    p: dict = {
        "pm": "", "pending_count": 0, "security_count": 0,
        "reboot_required": 0, "reboot_reason": "",
        "sample": [], "dk_state": "", "dk_version": "",
        "dk_engine_update": 0, "images": [], "error": "",
    }
    sec_extra = 0
    seen_pkgs: set[str] = set()
    for line in (out or "").splitlines():
        line = line.rstrip()
        if not line.strip():
            continue
        try:
            if line.startswith("PM "):
                p["pm"] = line[3:].strip()
            elif line.startswith("SEC "):
                sec_extra = int(line[4:].strip() or 0)
            elif line.startswith("UP|"):
                parts = line[3:].split("|")
                name = parts[0].strip() if parts else ""
                if not name or name in seen_pkgs:
                    continue
                seen_pkgs.add(name)
                frm = parts[1].strip() if len(parts) > 1 else ""
                to = parts[2].strip() if len(parts) > 2 else ""
                flag = parts[3].strip() if len(parts) > 3 else ""
                sec = flag.lower() in ("yes", "sec")
                p["sample"].append({"name": name, "from": frm, "to": to,
                                    "sec": sec})
                if sec:
                    p["security_count"] += 1
            elif line.startswith("REBOOT|"):
                parts = line[7:].split("|", 1)
                p["reboot_required"] = 1 if parts and parts[0].strip().lower() == "yes" else 0
                p["reboot_reason"] = parts[1].strip() if len(parts) > 1 else ""
            elif line.startswith("DKSTATE "):
                p["dk_state"] = line[8:].strip()
            elif line.startswith("DKVER "):
                p["dk_version"] = line[6:].strip()
            elif line.startswith("DKIMG "):
                parts = line[6:].strip().split("|")
                img = {"image": parts[0].strip() if parts else "",
                       "digest": parts[1].strip() if len(parts) > 1 else "",
                       "id": parts[2].strip() if len(parts) > 2 else "",
                       "created": parts[3].strip() if len(parts) > 3 else ""}
                if img["image"] and img["image"] != "<none>:<none>":
                    img["age_days"] = _age_days(img["created"])
                    p["images"].append(img)
            elif line.startswith("DKENG "):
                p["dk_engine_update"] = 1 if line[6:].strip().isdigit() and int(line[6:].strip()) > 0 else 0
        except (ValueError, IndexError):
            continue
    p["pending_count"] = len(p["sample"])
    if sec_extra > p["security_count"]:
        p["security_count"] = sec_extra
    p["sample"] = p["sample"][:60]
    p["images"] = p["images"][:MAX_IMAGES]
    return p


def _age_days(created: str) -> int | None:
    """'2026-05-01 12:00:00 +0000 UTC' -> whole days since (or None)."""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", created or "")
    if not m:
        return None
    try:
        import datetime as _dt
        d = _dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        return max(0, (_dt.date.today() - d).days)
    except ValueError:
        return None


def hub_repo_for(image_ref: str) -> str | None:
    """Classify an image ref for the Docker Hub update check.

    Returns the hub repository ('library/nginx', 'user/app') for Docker Hub
    images, or None for registries we cannot check anonymously (ghcr.io,
    quay.io, private hosts) and local/untagged images.
    """
    ref = (image_ref or "").strip()
    if not ref or ref.startswith("<none>"):
        return None
    if ":" in ref:
        repo, _, tag = ref.rpartition(":")
    else:
        repo, tag = ref, "latest"   # untagged refs mean :latest
    if not repo:
        return None
    first = repo.split("/")[0]
    if "." in first or first == "localhost" or ":" in first:
        return None  # explicit registry host (ghcr.io, quay.io, 10.0.0.5:5000…)
    return repo if "/" in repo else f"library/{repo}"


def hub_image_update(hub_repo: str, tag: str, local_digest: str) -> str:
    """Compare a local image digest against Docker Hub's tag digests.

    Returns 'current' | 'available' | 'unknown' (network/parse failure).
    """
    if not local_digest or not local_digest.startswith("sha256:"):
        return "unknown"  # locally built image — nothing to compare against
    url = f"https://hub.docker.com/v2/repositories/{hub_repo}/tags/{tag}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sentry-patcher"})
        with urllib.request.urlopen(req, timeout=HUB_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return "unknown"
    digests = set()
    for img in data.get("images") or []:
        if img.get("digest"):
            digests.add(img["digest"])
    if not digests:
        return "unknown"
    return "current" if local_digest in digests else "available"


def enrich_images(images: list[dict]) -> None:
    """Add an 'update' field to each image (hub check; in-place)."""
    for img in images:
        ref = img.get("image", "")
        repo, _, tag = ref.rpartition(":")
        if not repo:
            repo, tag = ref, "latest"
        hub = hub_repo_for(ref)
        if hub is None:
            img["update"] = "local" if not img.get("digest") else "unknown"
            continue
        img["update"] = hub_image_update(hub, tag or "latest", img.get("digest", ""))


def smart_disk_issues(snap: dict | None) -> list[dict]:
    """SMART problems in a latest_smart() snapshot: failing health, or any
    reallocated / pending / uncorrectable sector counters above zero on a
    disk that actually reports SMART. Virtual disks (no SMART) are fine."""
    issues: list[dict] = []
    if not snap or not snap.get("data"):
        return issues
    for d in (snap["data"].get("disks") or []):
        if not d.get("smart"):
            continue
        health = (d.get("health") or "").upper()
        attrs = {a.get("name"): (a.get("raw_i") if a.get("raw_i") is not None else a.get("raw"))
                 for a in (d.get("attrs") or [])}

        def num(key):
            v = attrs.get(key)
            try:
                return int(v)
            except (TypeError, ValueError):
                return 0
        bad = []
        if health and health not in ("PASSED", "OK"):
            bad.append(f"health {health}")
        if num("Reallocated_Sector_Ct") > 0:
            bad.append(f"{num('Reallocated_Sector_Ct')} reallocated sectors")
        if num("Current_Pending_Sector") > 0:
            bad.append(f"{num('Current_Pending_Sector')} pending sectors")
        if num("Offline_Uncorrectable") > 0:
            bad.append(f"{num('Offline_Uncorrectable')} uncorrectable")
        if bad:
            issues.append({"disk": d.get("name", "?"), "model": d.get("model", ""),
                           "issues": "; ".join(bad)})
    return issues


class PatchManager:
    """Periodic patch-state sampling + owner-triggered install/pull jobs."""

    INTERVAL_SEC = 6 * 3600        # auto re-check cadence per system
    STAGGER_SEC = 15               # pause between hosts in one cycle
    CHECK_TIMEOUT = 180            # sampler exec timeout (apt update included)
    JOB_TIMEOUT = 3600             # install/pull jobs: hard cap 1h

    def __init__(self, db):
        self.db = db
        self.tasks: dict[str, asyncio.Task] = {}
        self._loop: asyncio.Task | None = None

    # -- lifecycle -----------------------------------------------------------

    def start(self):
        if self._loop and not self._loop.done():
            return
        self._loop = asyncio.create_task(self._cycle_loop())

    def stop(self):
        if self._loop:
            self._loop.cancel()
            self._loop = None
        for t in list(self.tasks.values()):
            t.cancel()
        self.tasks.clear()

    def busy(self, system_id: str) -> bool:
        row = self.db.get_system_patches(system_id)
        return bool(row and row.get("job_state") in ("checking", "installing", "pulling"))

    async def reconcile_interrupted(self):
        """A server restart kills in-flight jobs; mark them honestly."""
        self.db.interrupt_patch_jobs()

    async def _cycle_loop(self):
        await asyncio.sleep(20)  # let the app finish starting first
        while True:
            try:
                systems = [s for s in self.db.list_systems() if s["enabled"]]
                for s in systems:
                    try:
                        await self.check_system(s["id"])
                    except Exception as exc:  # noqa: BLE001
                        log.warning("patch check failed for %s: %s", s["name"], exc)
                        self._record_error(s["id"], f"{type(exc).__name__}: {exc}")
                    await asyncio.sleep(self.STAGGER_SEC)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("patch cycle crashed")
            await asyncio.sleep(self.INTERVAL_SEC)

    # -- checks ----------------------------------------------------------------

    async def start_check(self, system_id: str):
        if self.busy(system_id):
            raise RuntimeError("a patch job is already running for this system")
        self.db.ensure_patch_row(system_id)
        self.db.set_patch_job(system_id, "checking", "checking patch status…")
        self._spawn(system_id, self._check_task(system_id))

    async def _check_task(self, system_id: str):
        try:
            await self.check_system(system_id)
            self.db.set_patch_job(system_id, "done", "patch status refreshed",
                                  ts=time.time())
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("patch check failed %s: %s", system_id, exc)
            self._record_error(system_id, f"{type(exc).__name__}: {exc}", job_done=True)

    async def check_system(self, system_id: str):
        """One full patch-status pass: connect, sample, enrich, persist."""
        from .osscan import ssh_audit
        sysrow = self.db.get_system(system_id)
        if not sysrow:
            raise RuntimeError("system not found")
        cred = self.db.get_cred(sysrow["cred_id"])
        if not cred:
            raise RuntimeError("system has no credential")
        runtime = {**cred, "host": sysrow["host"], "port": sysrow["port"] or 22}

        def _run():
            client = ssh_audit.connect(runtime, 15)
            try:
                _, out, _err = client.exec_command(PATCH_SAMPLER, timeout=self.CHECK_TIMEOUT)
                return out.read().decode("utf-8", "replace")
            finally:
                client.close()

        out = await asyncio.to_thread(_run)
        p = parse_patch_output(out)
        if p["images"]:
            await asyncio.to_thread(enrich_images, p["images"])
        p["error"] = ""
        self.db.upsert_system_patches(system_id, **p)

    def _record_error(self, system_id: str, msg: str, job_done: bool = False):
        fields = {"error": msg[:400]}
        if job_done:
            fields.update(job_state="failed", job_msg=msg[:400], job_ts=time.time())
        self.db.upsert_system_patches(system_id, **fields)

    # -- owner-triggered jobs ------------------------------------------------------

    async def start_install(self, system_id: str):
        if self.busy(system_id):
            raise RuntimeError("a patch job is already running for this system")
        row = self.db.get_system_patches(system_id)
        pm = (row or {}).get("pm", "")
        if pm not in INSTALL_CMDS:
            raise RuntimeError(f"no known package manager on this host (pm={pm or '?'}) — "
                               "run a patch check first")
        self.db.ensure_patch_row(system_id)
        self.db.set_patch_job(system_id, "installing",
                               f"installing updates via {pm}… (output streams to the job log)")
        self._spawn(system_id, self._install_task(system_id, pm))

    async def _install_task(self, system_id: str, pm: str):
        try:
            out = await self._run_job(system_id, INSTALL_CMDS[pm])
            ok = not re.search(r"(?im)^(E: |error: |failed|cannot|denied)", out or "")
            # 'sudo: a password is required' / apt failures are the usual suspects
            if re.search(r"(?i)(password is required|sudo.*required|unable to lock|E: )", out or ""):
                ok = False
            state = "" if ok else "failed"
            msg = (f"updates installed via {pm}" if ok
                   else f"install failed via {pm} — see output")
            self.db.set_patch_job(system_id, state, msg, output=out)
            self._log_alert(system_id, f"🩹 Sentry: {msg} on "
                           f"{self._name(system_id)}", "info" if ok else "warn")
            if ok:
                try:
                    await self.check_system(system_id)  # refresh state after install
                except Exception:
                    log.exception("post-install patch refresh failed")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self.db.set_patch_job(system_id, "failed",
                                  f"install crashed: {type(exc).__name__}: {exc}",
                                  output=str(exc)[:MAX_OUTPUT])

    async def start_pull(self, system_id: str):
        if self.busy(system_id):
            raise RuntimeError("a patch job is already running for this system")
        row = self.db.get_system_patches(system_id)
        imgs = [i for i in ((row or {}).get("images") or [])
                if i.get("update") == "available"]
        if not imgs:
            raise RuntimeError("no images with available updates to pull")
        self.db.ensure_patch_row(system_id)
        self.db.set_patch_job(system_id, "pulling",
                               f"pulling {len(imgs)} updated image(s)…")
        self._spawn(system_id, self._pull_task(system_id, imgs))

    async def _pull_task(self, system_id: str, imgs: list[dict]):
        try:
            lines = []
            ok_n = 0
            for img in imgs[:15]:
                ref = img.get("image", "")
                out = await self._run_job(system_id, f"docker pull {ref}", tail_only=True)
                last = (out or "").strip().splitlines()[-1:] or [""]
                lines.append(f"== {ref}: {last[0][:200]}")
                if "Digest: sha256:" in (out or "") or "up to date" in (out or "").lower() \
                        or "downloaded newer image" in (out or ""):
                    ok_n += 1
                else:
                    lines.append(f"   !! pull problem: {last[0][:300]}")
            ok = ok_n == len(imgs)
            msg = (f"pulled {ok_n}/{len(imgs)} image update(s)"
                   + ("" if ok else " — some pulls failed"))
            self.db.set_patch_job(system_id, "done" if ok else "failed", msg,
                                  output="\n".join(lines))
            self._log_alert(system_id, f"🐳 Sentry: {msg} on {self._name(system_id)}",
                            "info" if ok else "warn")
            try:
                await self.check_system(system_id)
            except Exception:
                log.exception("post-pull patch refresh failed")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self.db.set_patch_job(system_id, "failed",
                                  f"pull crashed: {type(exc).__name__}: {exc}",
                                  output=str(exc)[:MAX_OUTPUT])

    async def _run_job(self, system_id: str, cmd: str, tail_only: bool = False) -> str:
        """Run one command on the host over a fresh SSH connection."""
        from .osscan import ssh_audit
        sysrow = self.db.get_system(system_id)
        cred = self.db.get_cred(sysrow["cred_id"])
        runtime = {**cred, "host": sysrow["host"], "port": sysrow["port"] or 22}

        def _run():
            client = ssh_audit.connect(runtime, 15)
            try:
                _, out, err = client.exec_command(cmd, timeout=self.JOB_TIMEOUT)
                text = out.read().decode("utf-8", "replace")
                etext = err.read().decode("utf-8", "replace")
                return (text + ("\n" + etext if etext else ""))[-MAX_OUTPUT:]
            finally:
                client.close()

        return await asyncio.to_thread(_run)

    def _spawn(self, system_id: str, coro):
        task = asyncio.create_task(coro)
        self.tasks[system_id] = task
        task.add_done_callback(lambda t: self.tasks.pop(system_id, None))

    def _name(self, system_id: str) -> str:
        sysrow = self.db.get_system(system_id)
        return sysrow["name"] if sysrow else system_id

    def _log_alert(self, system_id: str, message: str, severity: str):
        self.db.insert_alert(time.time(), system_id, self._name(system_id),
                             "patch", "update", severity, message)


def compute_overview(db) -> dict:
    """Dashboard KPIs: offline systems, needs-patching, medium/high vulns,
    SMART issues. Pure read — safe to call on every dashboard load."""
    systems = db.list_systems()
    patches = {p["system_id"]: p for p in db.list_system_patches()}
    offline, needs_patch, smart_issues, vuln = [], [], [], []
    for s in systems:
        entry = {"id": s["id"], "name": s["name"], "host": s["host"]}
        if not s["enabled"]:
            continue  # paused systems are neither online nor offline
        st = s["status"]
        if st in ("unreachable", "no-credential"):
            offline.append({**entry, "status": st})
        p = patches.get(s["id"])
        if p and not p.get("error") and (p.get("pending_count", 0) > 0
                                         or p.get("reboot_required")):
            needs_patch.append({**entry, "pending": p.get("pending_count", 0),
                                "security": p.get("security_count", 0),
                                "reboot": bool(p.get("reboot_required"))})
        issues = smart_disk_issues(db.latest_smart(s["id"]))
        if issues:
            smart_issues.append({**entry, "issues": issues})
        row = db.latest_host_findings(s["host"])
        if row:
            sev = {k: row.get(k, 0) or 0 for k in ("critical", "high", "medium")}
            if sum(sev.values()) > 0:
                vuln.append({**entry, **sev, "scan_id": row.get("scan_id", "")})
    return {"offline": offline, "needs_patch": needs_patch,
            "vuln": vuln, "smart_issues": smart_issues,
            "infra": infra.infra_issues(db),
            "cve": db.cve_counts(),
            "systems_total": len(systems), "ts": time.time()}