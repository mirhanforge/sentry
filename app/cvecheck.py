"""Fleet CVE checking against OSV.dev (free, keyless vulnerability database).

For every monitored Debian/Ubuntu system the installed package inventory is
collected over SSH, deduplicated fleet-wide by (package, version, ecosystem),
and queried against OSV.dev in batches. Vulnerability details (severity via
the distro word or a stdlib CVSS v3 vector parser, fixed version, description)
are fetched per unique vuln id.

Findings live in ``cve_findings``; every run records a job row in ``cve_jobs``.
Findings first seen in a run are NEW; findings whose severity/description/fix
changed are UPDATED. The table is pruned to the current result set only when
every system was inventoried successfully (a failed system must not make its
CVEs silently disappear). Runs daily + on demand ("Check now").

Pure read/check — no host is ever modified.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import json
import logging
import re
import time
import urllib.error
import urllib.request

log = logging.getLogger("sentry.cvecheck")

OSV_API = "https://api.osv.dev"
_HEADERS = {"User-Agent": "Sentry/1.0 (fleet CVE check)",
            "Content-Type": "application/json"}
BATCH = 100              # package queries per OSV batch request
BATCH_PAUSE = 0.15       # politeness delay between batch requests
MAX_DETAIL_WORKERS = 8
MAX_DETAILS = 2000       # cap detail fetches per run (logged when exceeded)
COLLECT_TIMEOUT = 120

# Read-only inventory: distro id/version + dpkg name|version list.
COLLECT_CMD = r"""
OSID=none; VER=none
[ -r /etc/os-release ] && . /etc/os-release
echo "OSID|${ID:-none}|${VERSION_ID:-none}"
command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Package}|${Version}\n' 2>/dev/null
"""


def parse_inventory(out: str) -> tuple[str, str, list[tuple[str, str]]]:
    """COLLECT_CMD output -> (os_id, version_id, [(name, version)] deduped)."""
    os_id, ver = "none", "none"
    pkgs: list[tuple[str, str]] = []
    seen = set()
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("OSID|"):
            parts = line.split("|")
            os_id = (parts[1] if len(parts) > 1 else "none").strip().lower() or "none"
            ver = (parts[2] if len(parts) > 2 else "none").strip() or "none"
        elif "|" in line:
            name, _, version = line.partition("|")
            name, version = name.strip(), version.strip()
            if name and version and (name, version) not in seen:
                seen.add((name, version))
                pkgs.append((name, version))
    return os_id, ver, pkgs


def ecosystem_for(os_id: str, version_id: str) -> str | None:
    """Map a distro to its OSV ecosystem, or None when unsupported."""
    ver = (version_id or "").strip()
    if not ver or ver == "none":
        return None
    if os_id == "debian":
        major = ver.split(".")[0]
        return f"Debian:{major}" if major.isdigit() else None
    if os_id == "ubuntu":
        # OSV uses the release series (Ubuntu:24.04), not point releases
        m = re.match(r"^(\d+)\.(\d+)", ver)
        return f"Ubuntu:{m.group(1)}.{m.group(2)}" if m else None
    return None


# ---------------------------------------------------------------------------
# CVSS v3.1 base score from a vector string (stdlib-only, for distros that
# publish vectors instead of a severity word).
# ---------------------------------------------------------------------------
_AV = {"N": 0.85, "A": 0.65, "L": 0.45, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_SEV_WORD = {"critical": "critical", "high": "high", "moderate": "medium",
             "medium": "medium", "low": "low", "negligible": "low", "none": "none"}


def cvss3_from_vector(vector: str) -> float | None:
    m = dict(p.split(":", 1) for p in (vector or "").split("/") if ":" in p)
    try:
        av, ac, ui = _AV[m["AV"]], _AC[m["AC"]], _UI[m["UI"]]
        s = m["S"]
        if s == "C":
            pr = {"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
        else:
            pr = {"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
        c, i, a = _CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]]
    except (KeyError, IndexError):
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if iss <= 0:
        return 0.0
    if s == "U":
        impact = 6.42 * iss
        base = min(impact + 8.22 * av * ac * pr * ui, 10)
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        if impact <= 0:
            return 0.0
        base = min(1.08 * (impact + 8.22 * av * ac * pr * ui), 10)
    import math
    return math.ceil(base * 10) / 10


def severity_from_detail(detail: dict) -> str:
    """critical/high/medium/low/none/unknown from an OSV vuln detail."""
    entries = detail.get("severity") or []
    for entry in entries:
        if entry.get("type") in ("Ubuntu", "Debian", "GHSA", "RedHat", "SUSE", "CERT"):
            word = _SEV_WORD.get(str(entry.get("score", "")).strip().lower())
            if word:
                return word
    for entry in entries:
        if str(entry.get("type", "")).upper().startswith("CVSS"):
            score = cvss3_from_vector(str(entry.get("score", "")))
            if score is not None:
                if score >= 9.0:
                    return "critical"
                if score >= 7.0:
                    return "high"
                if score >= 4.0:
                    return "medium"
                if score > 0.0:
                    return "low"
                return "none"
    return "unknown"


def fixed_from_detail(detail: dict) -> str:
    """First fixed version(s) recorded across ECOSYSTEM ranges."""
    fixes: list[str] = []
    for aff in detail.get("affected") or []:
        for rg in aff.get("ranges") or []:
            if rg.get("type") != "ECOSYSTEM":
                continue
            for ev in rg.get("events") or []:
                if "fixed" in ev:
                    fixes.append(str(ev["fixed"]))
    return ", ".join(dict.fromkeys(fixes))


def cve_aliases(detail: dict) -> list[str]:
    out = [str(a) for a in (detail.get("aliases") or [])
           if str(a).upper().startswith("CVE-")]
    vid = str(detail.get("id", ""))
    if vid.upper().startswith("CVE-") and vid not in out:
        out.insert(0, vid)
    return out


# ---------------------------------------------------------------------------
# OSV.dev client (batch queries + per-vuln details, with polite retries)
# ---------------------------------------------------------------------------

def _osv_request(path: str, data: bytes | None = None, retries: int = 3):
    for attempt in range(retries):
        try:
            req = urllib.request.Request(OSV_API + path, data=data,
                                         method="POST" if data else "GET")
            for k, v in _HEADERS.items():
                req.add_header(k, v)
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(2 ** attempt)
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt < retries - 1:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError(f"OSV unreachable: {e}") from e
    raise RuntimeError("OSV retries exhausted")


def osv_query_batch(queries: list[dict]) -> list[list[str]]:
    """[{package:{name,ecosystem}, version}] -> per-query list of vuln ids."""
    out: list[list[str]] = []
    for i in range(0, len(queries), BATCH):
        chunk = queries[i:i + BATCH]
        res = _osv_request("/v1/querybatch", json.dumps({"queries": chunk}).encode())
        for item in res.get("results", []):
            out.append([v.get("id") for v in item.get("vulns", []) if v.get("id")])
        if i + BATCH < len(queries):
            time.sleep(BATCH_PAUSE)
    return out


def osv_vuln_detail(vid: str) -> dict | None:
    try:
        return _osv_request(f"/v1/vulns/{urllib.parse.quote(vid)}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------

class CVEChecker:
    """Daily fleet CVE check + owner-triggered 'Check now'."""

    INTERVAL_SEC = 24 * 3600

    def __init__(self, db):
        self.db = db
        self._loop: asyncio.Task | None = None
        self._task: asyncio.Task | None = None
        self._running = False

    # -- lifecycle -----------------------------------------------------------

    def start(self):
        if self._loop and not self._loop.done():
            return
        self._loop = asyncio.create_task(self._cycle_loop())

    def stop(self):
        if self._loop:
            self._loop.cancel()
            self._loop = None
        if self._task:
            self._task.cancel()
            self._task = None

    def busy(self) -> bool:
        if self._running:
            return True
        job = self.db.cve_latest_job()
        return bool(job and job.get("status") == "running")

    async def reconcile_interrupted(self):
        self.db.interrupt_cve_jobs()

    async def start_now(self):
        if self.busy():
            raise RuntimeError("a CVE check is already running")
        self._task = asyncio.create_task(self._run_cycle())

    async def _cycle_loop(self):
        await asyncio.sleep(90)  # let the app finish starting first
        while True:
            try:
                await self._run_cycle()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("CVE cycle crashed")
            await asyncio.sleep(self.INTERVAL_SEC)

    async def _run_cycle(self):
        if self._running:
            return
        self._running = True
        job_id = self.db.cve_start_job()
        try:
            summary = await asyncio.to_thread(self._check_fleet)
            self.db.cve_finish_job(job_id, "done", summary["message"],
                                   packages=summary["packages"],
                                   vulns=summary["vulns"],
                                   new_count=summary["new"])
        except asyncio.CancelledError:
            self.db.cve_finish_job(job_id, "failed", "cancelled")
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("CVE check failed: %s", exc)
            self.db.cve_finish_job(job_id, "failed",
                                   f"{type(exc).__name__}: {exc}"[:400])
        finally:
            self._running = False

    # -- the actual check (runs in a worker thread) ----------------------------

    def _check_fleet(self) -> dict:
        from .osscan import ssh_audit
        systems = [s for s in self.db.list_systems() if s["enabled"]]
        queries: dict[tuple[str, str, str], dict] = {}
        ok = 0
        for s in systems:
            try:
                cred = self.db.get_cred(s["cred_id"])
                if not cred:
                    continue
                runtime = {**cred, "host": s["host"], "port": s["port"] or 22}

                def _run():
                    client = ssh_audit.connect(runtime, 15)
                    try:
                        _, out, _err = client.exec_command(
                            COLLECT_CMD, timeout=COLLECT_TIMEOUT)
                        return out.read().decode("utf-8", "replace")
                    finally:
                        client.close()

                os_id, ver, pkgs = parse_inventory(_run())
                eco = ecosystem_for(os_id, ver)
                if not eco:
                    log.info("no OSV ecosystem for %s (%s %s)",
                             s["name"], os_id, ver)
                    continue
                ok += 1
                for name, version in pkgs:
                    ent = queries.setdefault((name, version, eco), {"systems": []})
                    if s["name"] not in ent["systems"]:
                        ent["systems"].append(s["name"])
            except Exception as exc:  # noqa: BLE001
                log.warning("CVE inventory failed for %s: %s", s["name"], exc)
        if not queries:
            raise RuntimeError("no package inventory collected")

        # batch-query OSV (queries ordered same as keys)
        qlist = [{"package": {"name": n, "ecosystem": e}, "version": v}
                 for (n, v, e) in queries]
        results = osv_query_batch(qlist)
        hits: dict[str, set] = {}
        for key, vids in zip(queries.keys(), results):
            for vid in vids:
                hits.setdefault(vid, set()).add(key)

        # details (parallel, capped)
        vids = sorted(hits)
        details: dict[str, dict] = {}
        if len(vids) > MAX_DETAILS:
            log.warning("CVE check: %d vulns found, capping details at %d",
                        len(vids), MAX_DETAILS)
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=MAX_DETAIL_WORKERS) as ex:
            futs = {ex.submit(osv_vuln_detail, vid): vid for vid in vids[:MAX_DETAILS]}
            for fut in concurrent.futures.as_completed(futs):
                vid = futs[fut]
                try:
                    d = fut.result()
                    if d:
                        details[vid] = d
                except Exception as exc:  # noqa: BLE001
                    log.warning("CVE detail fetch failed %s: %s", vid, exc)

        # persist
        now = time.time()
        new_count = updated_count = 0
        keep: set[str] = set()
        for vid, keys in hits.items():
            d = details.get(vid, {})
            sev = severity_from_detail(d)
            fixed = fixed_from_detail(d)
            text = re.sub(r"\s+", " ", (d.get("details") or "").strip())[:600]
            aliases = json.dumps(cve_aliases(d))
            published = str(d.get("published") or "")
            for key in keys:
                name, version, eco = key
                fid = hashlib.sha1(
                    f"{vid}|{eco}|{name}|{version}".encode(),
                    usedforsecurity=False).hexdigest()[:16]
                chash = hashlib.sha1(
                    f"{sev}|{fixed}|{text}".encode(),
                    usedforsecurity=False).hexdigest()[:16]
                is_new, is_updated = self.db.cve_upsert_finding(
                    fid, vid, aliases, eco, name, version,
                    queries[key]["systems"], sev, fixed, text, published, chash)
                keep.add(fid)
                if is_new:
                    new_count += 1
                elif is_updated:
                    updated_count += 1
        # prune only when every system was inventoried (full-fleet semantics)
        pruned = self.db.cve_prune(sorted(keep)) if ok == len(systems) else 0

        capped = f" · details capped at {MAX_DETAILS}" if len(vids) > MAX_DETAILS else ""
        return {"packages": len(queries), "vulns": len(hits), "new": new_count,
                "message": (f"checked {ok}/{len(systems)} systems · "
                            f"{len(queries)} unique packages · {len(hits)} CVEs · "
                            f"{new_count} new · {updated_count} updated"
                            f"{capped} · pruned {pruned}")}