"""Scan orchestration: ports -> service detection -> probes/signatures -> findings."""
from __future__ import annotations

import asyncio
import logging
import re

from .db import DB
from .osscan import audit as os_audit
from .scanner import probes as probe_mod
from .scanner.matcher import match_banner_plugin
from .scanner.net import expand_targets, scan_ports
from .scanner.services import TLS_PORTS, detect_service

log = logging.getLogger("sentry.engine")

SEV_WEIGHT = {"critical": 10.0, "high": 5.0, "medium": 2.5, "low": 1.0, "info": 0.1}
MAX_CONCURRENT_SCANS = 3
HOST_CONCURRENCY = 4  # hosts scanned in parallel within one scan


def _resolve_cred_patterns(creds: list[dict]) -> list[dict]:
    """Pre-resolve literal hostname patterns to their IPs so a CIDR (IP-target)
    scan still matches credentials scoped to hostnames — LANs often lack PTR
    records, so reverse lookups per host cannot bridge name patterns."""
    import socket
    out = []
    for cred in creds:
        ips: list[str] = []
        for pat in (cred.get("host_pattern") or "").split(","):
            pat = pat.strip()
            if pat and not any(c in pat for c in "*?[") and not re.fullmatch(r"[\d.]+", pat):
                try:
                    ip = socket.gethostbyname(pat)
                    if ip and ip not in ips:
                        ips.append(ip)
                except OSError:
                    pass
        out.append({**cred, "ips": ips})
    return out


class ScanManager:
    def __init__(self, db: DB, plugins: list[dict]):
        self.db = db
        self.plugins = plugins
        self.plugins_by_id = {p["id"]: p for p in plugins}
        self.banner_plugins = [p for p in plugins if p["detection"]["type"] == "banner"]
        self.port_plugins = [p for p in plugins if p["detection"]["type"] == "port"]
        self.probe_plugins = [p for p in plugins if p["detection"]["type"] == "probe"]
        self.os_plugins = [p for p in plugins if p["detection"]["type"] == "os"]
        self.tasks: dict[str, asyncio.Task] = {}
        self.cancelled: set[str] = set()
        stale = db.reconcile_interrupted()
        if stale:
            log.warning("marked %d scan(s) as interrupted (server restarted mid-scan)", stale)

    # ------------------------------------------------------------------ API

    def create(self, name: str, targets_raw: str, ports: list[int],
               port_profile: str, opts: dict) -> tuple[str, list[str]]:
        running = sum(1 for t in self.tasks.values() if not t.done())
        if running >= MAX_CONCURRENT_SCANS:
            raise RuntimeError(f"too many concurrent scans (max {MAX_CONCURRENT_SCANS})")
        targets = expand_targets(targets_raw, int(opts.get("max_hosts", 64)))
        if not targets:
            raise ValueError("no valid targets")
        cred_ids = list(opts.get("credential_ids") or [])
        cred_records = [c for cid in cred_ids if (c := self.db.get_cred(cid))]
        scan_id = self.db.create_scan(name, targets, port_profile, len(ports), opts, cred_ids)
        self.tasks[scan_id] = asyncio.create_task(self._run(scan_id, targets, ports, opts, cred_records))
        return scan_id, targets

    def cancel(self, scan_id: str) -> bool:
        task = self.tasks.get(scan_id)
        if task and not task.done():
            self.cancelled.add(scan_id)
            self.db.update_scan(scan_id, status="cancelling")
            return True
        return False

    # ------------------------------------------------------------------ run

    async def _run(self, scan_id: str, targets: list[str], ports: list[int], opts: dict,
                   cred_records: list[dict] | None = None):
        timeout = float(opts.get("timeout", 1.0))
        concurrency = int(opts.get("concurrency", 800))
        active_probes = bool(opts.get("active_probes", True))
        cred_records = cred_records or []
        if cred_records:
            cred_records = await asyncio.to_thread(_resolve_cred_patterns, cred_records)
        total = len(targets)
        findings_total = 0
        host_risks: list[float] = []
        self.db.update_scan(scan_id, status="running", phase="starting")
        try:
            sem = asyncio.Semaphore(HOST_CONCURRENCY)
            done = 0

            async def run_host(host: str) -> tuple[int, float]:
                async with sem:
                    if scan_id in self.cancelled:
                        return 0, 0.0
                    try:
                        return await self._scan_host(
                            scan_id, host, ports, timeout, concurrency, active_probes,
                            cred_records)
                    except Exception as exc:  # keep going on per-host errors
                        log.exception("scan error on %s", host)
                        self.db.insert_finding(
                            scan_id, host, None,
                            {"id": "SEN-9999", "name": "Scan error", "family": "Internal",
                             "severity": "info", "cvss": 0,
                             "description": "An internal error occurred while scanning this host.",
                             "solution": "See server logs."},
                            f"{type(exc).__name__}: {exc}")
                        return 1, 0.0

            tasks = [asyncio.create_task(run_host(h)) for h in targets]
            for fut in asyncio.as_completed(tasks):
                n_findings, risk = await fut
                if scan_id in self.cancelled:
                    for t in tasks:
                        t.cancel()
                    break
                if n_findings or risk:
                    findings_total += n_findings
                    host_risks.append(risk)
                done += 1
                self.db.update_scan(
                    scan_id, progress=done / total,
                    phase=f"scanned {done}/{total} hosts "
                          f"({HOST_CONCURRENCY} in parallel)")
            if scan_id in self.cancelled or done < total:
                self.db.finish_scan(scan_id, "cancelled", findings_total,
                                    len(host_risks), sum(host_risks))
            else:
                self.db.finish_scan(scan_id, "completed", findings_total,
                                    len(host_risks), round(sum(host_risks), 1))
        except Exception:
            log.exception("fatal scan error")
            self.db.finish_scan(scan_id, "error", findings_total, len(host_risks), 0)

    async def _scan_host(self, scan_id: str, host: str, ports: list[int],
                         timeout: float, concurrency: int, active_probes: bool,
                         cred_records: list[dict] | None = None) -> tuple[int, float]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        n_findings = 0

        def add_finding(port, plugin, evidence, refs=None):
            nonlocal n_findings
            key = (plugin["id"], port, evidence)
            if key in emitted:
                return
            emitted.add(key)
            self.db.insert_finding(scan_id, host, port, plugin, evidence, refs)
            counts[plugin["severity"]] = counts.get(plugin["severity"], 0) + 1
            n_findings += 1

        emitted: set[tuple] = set()

        open_ports = await scan_ports(host, ports, timeout=timeout, concurrency=concurrency)
        host_row = self.db.insert_host(scan_id, host, "up" if open_ports else "down",
                                       len(open_ports))
        if not open_ports:
            add_finding(None, self.plugins_by_id["SEN-1001"],
                        f"No open TCP ports found among {len(ports)} probed ports")
            self.db.update_host_stats(host_row, counts, 0)
            return n_findings, 0.0

        probe_cache: dict[str, object] = {}
        for port in open_ports:
            svc = await detect_service(host, port, timeout)

            # 1) Service detection (always)
            add_finding(port, self.plugins_by_id["SEN-1000"],
                        svc.banner or f"{svc.service} on tcp/{port} (no banner)")

            # 2) Port-open signatures
            for plugin in self.port_plugins:
                if port in plugin["detection"].get("ports", []):
                    add_finding(port, plugin, f"tcp/{port} open ({svc.service})")

            # 3) Banner/version signatures
            for plugin in self.banner_plugins:
                evidence = match_banner_plugin(plugin, svc)
                if evidence:
                    add_finding(port, plugin, evidence)

            # 4) Active configuration probes
            if active_probes:
                for plugin in self.probe_plugins:
                    det = plugin["detection"]
                    allowed_ports = det.get("ports")
                    if allowed_ports and port not in allowed_ports:
                        continue
                    if det.get("tls") and port not in TLS_PORTS and not svc.tls:
                        continue
                    services = det.get("service")
                    if services:
                        wanted = {services} if isinstance(services, str) else set(services)
                        if svc.service not in wanted:
                            continue
                    probe_name = (det["probe"], port)
                    if probe_name not in probe_cache:
                        fn = probe_mod.PROBES[det["probe"]]
                        try:
                            probe_cache[probe_name] = await fn(host, port, timeout + 2, svc)
                        except Exception:
                            probe_cache[probe_name] = None
                    result = probe_cache[probe_name]
                    if isinstance(result, dict):
                        for plugin_id, evidence in result.items():
                            target_plugin = self.plugins_by_id.get(plugin_id)
                            if target_plugin:
                                add_finding(port, target_plugin, evidence or "detected")
                    elif result:
                        add_finding(port, plugin, str(result))

        if cred_records:
            n_findings += await self._credentials_audit(
                scan_id, host, cred_records, add_finding, host_row)

        risk = round(sum(SEV_WEIGHT[s] * c for s, c in counts.items()), 1)
        self.db.update_host_stats(host_row, counts, risk)
        return n_findings, risk

    async def _credentials_audit(self, scan_id: str, host: str, cred_records: list[dict],
                                 add_finding, host_row: int) -> int:
        """Run SSH/WinRM credentialed audits; emit findings + inventory. Returns count added."""
        from .osscan import ssh_audit, winrm_audit

        added = 0

        def a_add(plugin, evidence):
            nonlocal added
            if plugin:
                add_finding(None, plugin, evidence)
                added += 1

        aliases = await asyncio.to_thread(os_audit.host_aliases, host)

        for cred in cred_records:
            if not os_audit.credential_matches(cred, aliases):
                a_add(self.plugins_by_id.get("SEN-9003"),
                      f"credential '{cred['name']}' ({cred['type']}, user '{cred['username']}') "
                      f"was NOT applied: host pattern '{cred.get('host_pattern') or ''}' "
                      f"does not match this target (names: {', '.join(sorted(aliases))})")
                continue
            runtime = {**cred, "host": host}
            self.db.update_scan(scan_id, phase=f"credentialed audit ({cred['type']}) {host}")
            try:
                if cred["type"] == "ssh":
                    outputs = await asyncio.to_thread(ssh_audit.run_ssh_audit, runtime)
                    inv = os_audit.parse_unix(outputs)
                elif cred["type"] == "winrm":
                    payload = await asyncio.to_thread(winrm_audit.run_winrm_audit, runtime, host)
                    inv = os_audit.parse_windows(payload)
                else:
                    continue
            except Exception as exc:
                a_add(self.plugins_by_id.get("SEN-9002"),
                      f"{cred['type']} audit as '{cred['username']}' failed: "
                      f"{type(exc).__name__}: {exc}")
                continue

            self.db.insert_inventory(scan_id, host, inv.family, inv.to_json())
            if inv.os_name or inv.caption:
                self.db.set_host_os(host_row, inv.os_name or inv.caption)
                k = f" kernel {inv.kernel}" if inv.kernel else ""
                a_add(self.plugins_by_id.get("SEN-8001"),
                      f"OS: {inv.os_name or inv.caption}{k}")

            if inv.users:
                names = ", ".join(u.get("name", "?") for u in inv.users[:30])
                a_add(self.plugins_by_id.get("SEN-8002"),
                      f"{len(inv.users)} local accounts: {names}")
            if inv.packages:
                a_add(self.plugins_by_id.get("SEN-8003"),
                      f"{len(inv.packages)} installed packages")
            if inv.software:
                names = ", ".join(s.get("name", "?") for s in inv.software[:30])
                a_add(self.plugins_by_id.get("SEN-8003"),
                      f"{len(inv.software)} registered applications: {names}")
            if inv.hotfixes:
                nums = [int(m.group(1)) for h in inv.hotfixes
                        if (m := re.match(r"KB(\d+)", h, re.I))]
                latest = f"; latest KB{max(nums)}" if nums else ""
                a_add(self.plugins_by_id.get("SEN-8004"),
                      f"{len(inv.hotfixes)} Windows updates installed{latest}")
            if inv.services:
                a_add(self.plugins_by_id.get("SEN-8005"),
                      f"{len(inv.services)} enabled/running services")

            hw = inv.hardware
            if inv.disks or hw.get("cpu_model") or hw.get("ram_mb"):
                bits = []
                if hw.get("cpu_model"):
                    bits.append(f"{hw['cpu_model']} ({hw.get('cores') or hw.get('threads') or '?'} cores)")
                if hw.get("ram_mb"):
                    bits.append(f"{hw['ram_mb'] / 1024:.1f} GB RAM")
                if inv.disks:
                    dl = []
                    for d in inv.disks[:6]:
                        s = d.get("model") or d.get("name")
                        ser = f" s/n {d['serial']}" if d.get("serial") else ""
                        dl.append(f"{s}{ser} [{d.get('size', '?')}]")
                    bits.append(f"{len(inv.disks)} disk(s): " + ", ".join(dl))
                a_add(self.plugins_by_id.get("SEN-8006"), " · ".join(bits))

            if inv.pending.get("count"):
                base = self.plugins_by_id.get("SEN-7030")
                if base:
                    plugin = dict(base)
                    n, sec = inv.pending["count"], inv.pending.get("security") or 0
                    plugin["severity"] = "high" if sec else ("medium" if n >= 20 else "low")
                    plugin["cvss"] = 7.5 if sec else (5.0 if n >= 20 else 4.0)
                    ev = f"{n} package(s) upgradable via {inv.pending['pm']}"
                    if sec:
                        ev = (f"{n} package(s) upgradable via {inv.pending['pm']}, "
                              f"{sec} from a security repository pocket — "
                              f"known fixes pending on this host")
                    sample = "; ".join(
                        f"{p['name']} {p['from'] or '?'} -> {p['to']}"
                        for p in inv.pending["sample"][:6])
                    if sample:
                        ev += f". e.g.: {sample}"
                    a_add(plugin, ev)

            for plugin, evidence in os_audit.evaluate_os_plugins(self.os_plugins, inv):
                a_add(plugin, evidence)
        return added
