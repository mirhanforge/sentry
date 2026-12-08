"""SQLite persistence for scans, hosts and findings."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid

from . import secure_store

SEVERITIES = ["critical", "high", "medium", "low", "info"]

# llm engine raw samples older than this live only as llm_hourly aggregates
RETENTION_LLM_RAW = 24 * 3600

# tail of install/pull job output kept per system (patchmon writes more)
MAX_PATCH_OUTPUT = 6000

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    targets TEXT NOT NULL,
    port_profile TEXT,
    ports_count INTEGER,
    opts TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    phase TEXT DEFAULT '',
    progress REAL DEFAULT 0,
    started_at REAL,
    finished_at REAL,
    hosts_count INTEGER DEFAULT 0,
    findings_count INTEGER DEFAULT 0,
    risk_score REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    status TEXT NOT NULL,
    open_ports INTEGER DEFAULT 0,
    critical INTEGER DEFAULT 0, high INTEGER DEFAULT 0,
    medium INTEGER DEFAULT 0, low INTEGER DEFAULT 0, info INTEGER DEFAULT 0,
    risk_score REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    port INTEGER,
    protocol TEXT DEFAULT 'tcp',
    plugin_id TEXT NOT NULL,
    name TEXT NOT NULL,
    family TEXT,
    severity TEXT NOT NULL,
    cvss REAL DEFAULT 0,
    description TEXT,
    solution TEXT,
    evidence TEXT,
    refs TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_hosts_scan ON hosts(scan_id);
CREATE TABLE IF NOT EXISTS credentials (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    host_pattern TEXT DEFAULT '',
    port INTEGER,
    username TEXT NOT NULL,
    auth TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS inventory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    kind TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inventory_scan ON inventory(scan_id);
CREATE TABLE IF NOT EXISTS systems (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER DEFAULT 22,
    cred_id TEXT NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'unknown',
    os_name TEXT DEFAULT '',
    hw TEXT DEFAULT '{}',
    added_at REAL NOT NULL,
    last_seen REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    system_id TEXT NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    ts REAL NOT NULL,
    cpu REAL, load1 REAL, load5 REAL, load15 REAL,
    mem_pct REAL, mem_used_mb INTEGER, mem_total_mb INTEGER, swap_used_mb INTEGER,
    disk_pct REAL, net_rx_kbps REAL, net_tx_kbps REAL,
    temp_max REAL, sensors TEXT
);
CREATE INDEX IF NOT EXISTS idx_metrics_sys_ts ON metrics(system_id, ts);
CREATE TABLE IF NOT EXISTS metrics_hourly (
    system_id TEXT NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    hour INTEGER NOT NULL,
    cpu_avg REAL, cpu_max REAL, mem_avg REAL, mem_max REAL,
    temp_avg REAL, temp_max REAL, net_max REAL, samples INTEGER,
    PRIMARY KEY (system_id, hour)
);
CREATE TABLE IF NOT EXISTS smart_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    system_id TEXT NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    ts REAL NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_smart_sys ON smart_snapshots(system_id, ts);
CREATE TABLE IF NOT EXISTS llm_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    ts REAL NOT NULL,
    up INTEGER, service TEXT, model TEXT, port INTEGER,
    busy INTEGER, queued INTEGER,
    tok_s REAL, probe_ms INTEGER, probe_tokens INTEGER,
    gpu_util REAL, gpu_vram_used REAL, gpu_vram_total REAL,
    cpu REAL, mem_used REAL, mem_total REAL,
    disk_used REAL, disk_total REAL,
    prompt_delta INTEGER DEFAULT 0, gen_delta INTEGER DEFAULT 0,
    req_delta INTEGER DEFAULT 0, note TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_llm_ts ON llm_metrics(host, ts);
CREATE TABLE IF NOT EXISTS llm_hourly (
    host TEXT NOT NULL,
    hour INTEGER NOT NULL,
    samples INTEGER, up_frac REAL,
    tok_s_avg REAL, tok_s_max REAL,
    cpu_avg REAL, mem_avg REAL, gpu_avg REAL, vram_avg REAL,
    prompt_sum INTEGER, gen_sum INTEGER, req_sum INTEGER,
    PRIMARY KEY (host, hour)
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    system_id TEXT DEFAULT '',
    system_name TEXT DEFAULT '',
    component TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'warn',
    message TEXT NOT NULL,
    notified INTEGER DEFAULT 0,
    notify_error TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS alert_state (
    system_id TEXT NOT NULL,
    component TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'ok',
    detail TEXT DEFAULT '',
    since REAL,
    last_notified REAL DEFAULT 0,
    updated_at REAL,
    PRIMARY KEY (system_id, component)
);
CREATE TABLE IF NOT EXISTS system_docker (
    system_id TEXT PRIMARY KEY REFERENCES systems(id) ON DELETE CASCADE,
    ts REAL,
    daemon TEXT DEFAULT '',
    version TEXT DEFAULT '',
    containers TEXT DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS system_patches (
    system_id TEXT PRIMARY KEY REFERENCES systems(id) ON DELETE CASCADE,
    ts REAL DEFAULT 0,
    pm TEXT DEFAULT '',
    pending_count INTEGER DEFAULT 0,
    security_count INTEGER DEFAULT 0,
    reboot_required INTEGER DEFAULT 0,
    reboot_reason TEXT DEFAULT '',
    sample TEXT DEFAULT '[]',
    dk_state TEXT DEFAULT '',
    dk_version TEXT DEFAULT '',
    dk_engine_update INTEGER DEFAULT 0,
    images TEXT DEFAULT '[]',
    error TEXT DEFAULT '',
    job_state TEXT DEFAULT '',
    job_msg TEXT DEFAULT '',
    job_ts REAL DEFAULT 0,
    job_output TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cve_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    finished_at REAL,
    status TEXT DEFAULT 'running',
    message TEXT DEFAULT '',
    packages INTEGER DEFAULT 0,
    vulns INTEGER DEFAULT 0,
    new_count INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cve_findings (
    id TEXT PRIMARY KEY,
    vuln_id TEXT NOT NULL,
    aliases TEXT DEFAULT '[]',
    ecosystem TEXT DEFAULT '',
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    systems TEXT DEFAULT '[]',
    severity TEXT DEFAULT 'unknown',
    fixed_in TEXT DEFAULT '',
    details TEXT DEFAULT '',
    published TEXT DEFAULT '',
    content_hash TEXT DEFAULT '',
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_cve_findings_vuln ON cve_findings(vuln_id);
CREATE INDEX IF NOT EXISTS idx_cve_findings_pkg ON cve_findings(package);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    pw TEXT NOT NULL,
    role TEXT DEFAULT 'user',
    must_change INTEGER DEFAULT 0,
    created_at REAL DEFAULT 0,
    last_login REAL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS llm_engines (
    id TEXT PRIMARY KEY,
    cfg TEXT NOT NULL,
    enabled INTEGER DEFAULT 1,
    ts REAL DEFAULT 0
);
"""

_MIGRATIONS = [
    "ALTER TABLE scans ADD COLUMN credential_ids TEXT DEFAULT '[]'",
    "ALTER TABLE hosts ADD COLUMN os TEXT DEFAULT ''",
    "ALTER TABLE metrics ADD COLUMN uptime_sec REAL",
]


class DB:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.lock = threading.Lock()
        with self.lock:
            self.conn.executescript(SCHEMA)
            for stmt in _MIGRATIONS:
                try:
                    self.conn.execute(stmt)
                except sqlite3.OperationalError:
                    pass  # column already present
            self.conn.commit()
        try:
            import os
            os.chmod(path, 0o600)  # credentials are stored here
        except OSError:
            pass

    # -- scans ------------------------------------------------------------

    def create_scan(self, name: str, targets: list[str], port_profile: str,
                    ports_count: int, opts: dict, credential_ids: list[str] | None = None) -> str:
        scan_id = uuid.uuid4().hex[:12]
        with self.lock:
            self.conn.execute(
                "INSERT INTO scans (id,name,targets,port_profile,ports_count,opts,credential_ids,status,started_at)"
                " VALUES (?,?,?,?,?,?,?, 'queued', ?)",
                (scan_id, name, json.dumps(targets), port_profile, ports_count,
                 json.dumps(opts), json.dumps(credential_ids or []), time.time()))
            self.conn.commit()
        return scan_id

    def update_scan(self, scan_id: str, **fields):
        cols = ", ".join(f"{k}=?" for k in fields)
        with self.lock:
            self.conn.execute(f"UPDATE scans SET {cols} WHERE id=?",
                              (*fields.values(), scan_id))
            self.conn.commit()

    def finish_scan(self, scan_id: str, status: str, findings_count: int, hosts_count: int,
                    risk_score: float):
        self.update_scan(scan_id, status=status, finished_at=time.time(),
                         findings_count=findings_count, hosts_count=hosts_count,
                         risk_score=risk_score, progress=1.0)

    def list_scans(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT 200").fetchall()
        out = []
        for r in rows:
            s = dict(r)
            try:
                s["targets"] = json.loads(s["targets"])
                s["opts"] = json.loads(s["opts"] or "{}")
                s["credential_ids"] = json.loads(s.get("credential_ids") or "[]")
            except (TypeError, ValueError):
                pass
            out.append(s)
        return out

    def reconcile_interrupted(self) -> int:
        """A server restart kills in-flight scan tasks; their DB rows would stay
        'running' forever otherwise."""
        with self.lock:
            cur = self.conn.execute(
                "UPDATE scans SET status='error', phase='interrupted (server restart)', finished_at=?"
                " WHERE status IN ('queued', 'running', 'cancelling')", (time.time(),))
            self.conn.commit()
            return cur.rowcount

    def delete_scan(self, scan_id: str) -> bool:
        with self.lock:
            cur = self.conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            self.conn.execute("DELETE FROM hosts WHERE scan_id=?", (scan_id,))
            self.conn.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
            self.conn.commit()
            return cur.rowcount > 0

    # -- hosts / findings ---------------------------------------------------

    def insert_host(self, scan_id: str, address: str, status: str, open_ports: int):
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO hosts (scan_id,address,status,open_ports) VALUES (?,?,?,?)",
                (scan_id, address, status, open_ports))
            self.conn.commit()
            return cur.lastrowid

    def update_host_stats(self, host_row_id: int, counts: dict[str, int], risk: float):
        with self.lock:
            self.conn.execute(
                "UPDATE hosts SET critical=?,high=?,medium=?,low=?,info=?,risk_score=? WHERE id=?",
                (counts["critical"], counts["high"], counts["medium"], counts["low"],
                 counts["info"], risk, host_row_id))
            self.conn.commit()

    def insert_finding(self, scan_id: str, host: str, port: int | None, plugin: dict,
                       evidence: str, references: list[str] | None = None):
        refs = references if references is not None else (
            (plugin.get("cves", []) or []) + (plugin.get("refs", []) or []))
        with self.lock:
            self.conn.execute(
                "INSERT INTO findings (scan_id,host,port,plugin_id,name,family,severity,cvss,"
                "description,solution,evidence,refs,created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (scan_id, host, port, plugin["id"], plugin["name"], plugin.get("family", ""),
                 plugin["severity"], plugin.get("cvss", 0), plugin.get("description", ""),
                 plugin.get("solution", ""), evidence, json.dumps(refs), time.time()))
            self.conn.commit()

    # -- credentials ---------------------------------------------------------

    def create_cred(self, name: str, ctype: str, host_pattern: str, port: int | None,
                    username: str, auth: dict) -> str:
        cred_id = uuid.uuid4().hex[:10]
        with self.lock:
            self.conn.execute(
                "INSERT INTO credentials (id,name,type,host_pattern,port,username,auth,created_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (cred_id, name, ctype, host_pattern, port, username,
                 secure_store.encrypt(json.dumps(auth)), time.time()))
            self.conn.commit()
        return cred_id

    def list_creds(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id,name,type,host_pattern,port,username,created_at FROM credentials"
                " ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def get_cred(self, cred_id: str) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM credentials WHERE id=?", (cred_id,)).fetchone()
        if not row:
            return None
        cred = dict(row)
        cred["auth"] = json.loads(secure_store.decrypt(cred["auth"]))
        return cred

    def delete_cred(self, cred_id: str) -> bool:
        with self.lock:
            cur = self.conn.execute("DELETE FROM credentials WHERE id=?", (cred_id,))
            self.conn.commit()
            return cur.rowcount > 0

    # -- inventory -----------------------------------------------------------

    def insert_inventory(self, scan_id: str, host: str, kind: str, data: dict):
        with self.lock:
            self.conn.execute(
                "INSERT INTO inventory (scan_id,host,kind,data) VALUES (?,?,?,?)",
                (scan_id, host, kind, json.dumps(data, default=str)))
            self.conn.commit()

    def get_inventory(self, scan_id: str) -> dict[str, dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT host, kind, data FROM inventory WHERE scan_id=?", (scan_id,))
        out: dict[str, dict] = {}
        for r in rows:
            out.setdefault(r["host"], {})[r["kind"]] = json.loads(r["data"])
        return out

    def set_host_os(self, host_row_id: int, os_name: str):
        with self.lock:
            self.conn.execute("UPDATE hosts SET os=? WHERE id=?", (os_name, host_row_id))
            self.conn.commit()

    # -- systems / live monitoring -------------------------------------------

    def create_system(self, name: str, host: str, port: int, cred_id: str) -> str:
        sid = uuid.uuid4().hex[:10]
        with self.lock:
            self.conn.execute(
                "INSERT INTO systems (id,name,host,port,cred_id,added_at) VALUES (?,?,?,?,?,?)",
                (sid, name, host, port, cred_id, time.time()))
            self.conn.commit()
        return sid

    def list_systems(self) -> list[dict]:
        with self.lock:
            rows = [dict(r) for r in self.conn.execute(
                "SELECT s.*, c.username, c.type FROM systems s JOIN credentials c"
                " ON c.id=s.cred_id ORDER BY s.added_at")]
            for s in rows:
                m = self.conn.execute(
                    "SELECT * FROM metrics WHERE system_id=? ORDER BY ts DESC LIMIT 1",
                    (s["id"],)).fetchone()
                s["last_metric"] = dict(m) if m else None
        return rows

    def get_system(self, system_id: str) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM systems WHERE id=?", (system_id,)).fetchone()
        if not row:
            return None
        s = dict(row)
        s["hw"] = json.loads(s["hw"] or "{}")
        return s

    def set_system(self, system_id: str, **fields):
        if "hw" in fields and not isinstance(fields["hw"], str):
            fields["hw"] = json.dumps(fields["hw"], default=str)
        cols = ", ".join(f"{k}=?" for k in fields)
        with self.lock:
            self.conn.execute(f"UPDATE systems SET {cols} WHERE id=?",
                              (*fields.values(), system_id))
            self.conn.commit()

    def delete_system(self, system_id: str) -> bool:
        with self.lock:
            self.conn.execute("DELETE FROM alert_state WHERE system_id=?", (system_id,))
            self.conn.execute("DELETE FROM system_docker WHERE system_id=?", (system_id,))
            self.conn.execute("DELETE FROM system_patches WHERE system_id=?", (system_id,))
            cur = self.conn.execute("DELETE FROM systems WHERE id=?", (system_id,))
            self.conn.commit()
            return cur.rowcount > 0

    # -- alerts ------------------------------------------------------------

    def insert_alert(self, ts: float, system_id: str, system_name: str,
                     component: str, kind: str, severity: str,
                     message: str) -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO alerts (ts,system_id,system_name,component,kind,severity,message)"
                " VALUES (?,?,?,?,?,?,?)",
                (ts, system_id, system_name, component, kind, severity, message))
            self.conn.commit()
            return cur.lastrowid

    def mark_alert_notified(self, alert_id: int, notified: int, error: str = ""):
        with self.lock:
            self.conn.execute(
                "UPDATE alerts SET notified=?, notify_error=? WHERE id=?",
                (notified, error[:300], alert_id))
            self.conn.commit()

    def list_alerts(self, limit: int = 100) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM alerts ORDER BY ts DESC LIMIT ?",
                (max(1, min(limit, 500)),)).fetchall()
            return [dict(r) for r in rows]

    def purge_alerts(self, retain_sec: float) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM alerts WHERE ts<?",
                              (time.time() - retain_sec,))
            self.conn.commit()

    def get_alert_state(self, system_id: str, component: str) -> dict | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM alert_state WHERE system_id=? AND component=?",
                (system_id, component)).fetchone()
            return dict(row) if row else None

    def set_alert_state(self, system_id: str, component: str, state: str,
                        detail: str = "", since: float | None = None,
                        last_notified: float = 0.0):
        with self.lock:
            self.conn.execute(
                "INSERT INTO alert_state (system_id,component,state,detail,since,"
                " last_notified,updated_at) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(system_id,component) DO UPDATE SET state=excluded.state,"
                " detail=excluded.detail, since=COALESCE(excluded.since, alert_state.since),"
                " last_notified=excluded.last_notified, updated_at=excluded.updated_at",
                (system_id, component, state, detail, since, last_notified,
                 time.time()))
            self.conn.commit()

    def list_alert_states(self) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT * FROM alert_state ORDER BY system_id, component")]

    def delete_alert_state(self, system_id: str, component: str):
        with self.lock:
            self.conn.execute("DELETE FROM alert_state WHERE system_id=? AND component=?",
                              (system_id, component))
            self.conn.commit()

    def delete_stale_ct_states(self, system_id: str, keep: list[str]):
        """Drop ct: state rows for containers that no longer exist on the host
        (removed containers must not linger as 'failing' in digests)."""
        with self.lock:
            q = "DELETE FROM alert_state WHERE system_id=? AND component LIKE 'ct:%'"
            args: list = [system_id]
            if keep:
                q += " AND component NOT IN (" + ",".join("?" * len(keep)) + ")"
                args.extend(keep)
            self.conn.execute(q, args)
            self.conn.commit()

    # -- docker snapshots ----------------------------------------------------

    def upsert_system_docker(self, system_id: str, ts: float, daemon: str,
                             version: str, containers: list):
        with self.lock:
            self.conn.execute(
                "INSERT INTO system_docker (system_id,ts,daemon,version,containers)"
                " VALUES (?,?,?,?,?) ON CONFLICT(system_id) DO UPDATE SET"
                " ts=excluded.ts, daemon=excluded.daemon, version=excluded.version,"
                " containers=excluded.containers",
                (system_id, ts, daemon, version, json.dumps(containers)))
            self.conn.commit()

    def get_system_docker(self, system_id: str) -> dict | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM system_docker WHERE system_id=?",
                (system_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["containers"] = json.loads(d["containers"] or "[]")
            return d

    # -- patch status ---------------------------------------------------------

    _PATCH_JSON_COLS = ("sample", "images")

    def upsert_system_patches(self, system_id: str, **fields):
        """Partial upsert: only the given columns are written, so a status
        refresh never clobbers job fields (and vice versa)."""
        if not fields:
            return
        fields = dict(fields)
        fields.setdefault("ts", time.time())
        for col in self._PATCH_JSON_COLS:
            if col in fields and not isinstance(fields[col], str):
                fields[col] = json.dumps(fields[col], default=str)
        cols = ", ".join(fields)
        updates = ", ".join(f"{k}=excluded.{k}" for k in fields if k != "system_id")
        sql = (f"INSERT INTO system_patches (system_id, {cols}) VALUES (?, "
               + ", ".join("?" * len(fields)) + ") "
               f"ON CONFLICT(system_id) DO UPDATE SET {updates}")
        with self.lock:
            self.conn.execute(sql, (system_id, *fields.values()))
            self.conn.commit()

    def _patch_row(self, row) -> dict | None:
        if not row:
            return None
        d = dict(row)
        d["sample"] = json.loads(d.get("sample") or "[]")
        d["images"] = json.loads(d.get("images") or "[]")
        return d

    def get_system_patches(self, system_id: str) -> dict | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM system_patches WHERE system_id=?",
                (system_id,)).fetchone()
        return self._patch_row(row)

    def list_system_patches(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM system_patches ORDER BY system_id").fetchall()
        return [self._patch_row(r) for r in rows]

    def ensure_patch_row(self, system_id: str):
        """Create an empty patch row (ts=0 → 'not checked yet') without
        touching an existing one — lets job state persist before first check."""
        with self.lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO system_patches (system_id) VALUES (?)",
                (system_id,))
            self.conn.commit()

    def set_patch_job(self, system_id: str, state: str, msg: str = "",
                      output: str | None = None, ts: float | None = None):
        fields = {"job_state": state, "job_msg": msg[:400],
                  "job_ts": ts if ts is not None else time.time()}
        if output is not None:
            fields["job_output"] = output[-MAX_PATCH_OUTPUT:]
        cols = ", ".join(f"{k}=?" for k in fields)
        with self.lock:
            self.conn.execute(
                f"UPDATE system_patches SET {cols} WHERE system_id=?",
                (*fields.values(), system_id))
            self.conn.commit()

    def interrupt_patch_jobs(self):
        """Server restarted: in-flight jobs died with the old process."""
        with self.lock:
            self.conn.execute(
                "UPDATE system_patches SET job_state='failed', "
                "job_msg='interrupted — Sentry restarted mid-job' "
                "WHERE job_state IN ('checking','installing','pulling')", ())
            self.conn.commit()

    # -- CVE check (OSV.dev fleet scan) --------------------------------------

    def cve_start_job(self) -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO cve_jobs (started_at, status) VALUES (?, 'running')",
                (time.time(),))
            self.conn.commit()
            return cur.lastrowid

    def cve_finish_job(self, job_id: int, status: str, message: str,
                       packages: int = 0, vulns: int = 0, new_count: int = 0):
        with self.lock:
            self.conn.execute(
                "UPDATE cve_jobs SET finished_at=?, status=?, message=?, "
                "packages=?, vulns=?, new_count=? WHERE id=?",
                (time.time(), status, message[:400], packages, vulns,
                 new_count, job_id))
            self.conn.commit()

    def interrupt_cve_jobs(self):
        with self.lock:
            self.conn.execute(
                "UPDATE cve_jobs SET status='failed', "
                "message='interrupted — Sentry restarted mid-check', "
                "finished_at=? WHERE status='running'", (time.time(),))
            self.conn.commit()

    def cve_latest_job(self) -> dict | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM cve_jobs ORDER BY id DESC LIMIT 1").fetchone()
        return dict(row) if row else None

    def cve_done_cutoff(self) -> float | None:
        """Started_at of the most recent completed check (NEW/UPDATED cutoff)."""
        with self.lock:
            row = self.conn.execute(
                "SELECT started_at FROM cve_jobs WHERE status='done' "
                "ORDER BY id DESC LIMIT 1").fetchone()
        return row["started_at"] if row else None

    def cve_list_findings(self, limit: int = 3000) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM cve_findings ORDER BY first_seen DESC "
                "LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for k in ("systems", "aliases"):
                try:
                    d[k] = json.loads(d.get(k) or "[]")
                except (TypeError, ValueError):
                    d[k] = []
            out.append(d)
        return out

    def cve_upsert_finding(self, fid: str, vuln_id: str, aliases: str,
                           ecosystem: str, package: str, version: str,
                           systems: list, severity: str, fixed_in: str,
                           details: str, published: str,
                           content_hash: str) -> tuple[bool, bool]:
        """Insert or refresh one finding; returns (is_new, is_updated)."""
        now = time.time()
        with self.lock:
            row = self.conn.execute(
                "SELECT content_hash FROM cve_findings WHERE id=?",
                (fid,)).fetchone()
            if row is None:
                self.conn.execute(
                    "INSERT INTO cve_findings (id, vuln_id, aliases, ecosystem,"
                    " package, version, systems, severity, fixed_in, details,"
                    " published, content_hash, first_seen, last_seen)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fid, vuln_id, aliases, ecosystem, package, version,
                     json.dumps(systems), severity, fixed_in, details,
                     published, content_hash, now, now))
                self.conn.commit()
                return True, False
            updated = row["content_hash"] != content_hash
            self.conn.execute(
                "UPDATE cve_findings SET systems=?, severity=?, fixed_in=?,"
                " details=?, aliases=?, published=?, content_hash=?,"
                " last_seen=?, updated_at=? WHERE id=?",
                (json.dumps(systems), severity, fixed_in, details, aliases,
                 published, content_hash, now,
                 now if updated else None, fid))
            self.conn.commit()
            return False, updated

    def cve_prune(self, keep_ids: list) -> int:
        """Delete findings not in keep_ids (chunked for the var limit)."""
        removed = 0
        keep = set(keep_ids)
        with self.lock:
            doomed = [r["id"] for r in self.conn.execute(
                "SELECT id FROM cve_findings").fetchall()
                if r["id"] not in keep]
            for i in range(0, len(doomed), 500):
                chunk = doomed[i:i + 500]
                marks = ",".join("?" * len(chunk))
                cur = self.conn.execute(
                    f"DELETE FROM cve_findings WHERE id IN ({marks})", chunk)
                removed += cur.rowcount
            self.conn.commit()
        return removed

    def cve_counts(self) -> dict:
        """Totals for the dashboard KPI card."""
        with self.lock:
            total = self.conn.execute(
                "SELECT COUNT(*) FROM cve_findings").fetchone()[0]
            row = self.conn.execute(
                "SELECT started_at FROM cve_jobs WHERE status='done' "
                "ORDER BY id DESC LIMIT 1").fetchone()
            cutoff = row["started_at"] if row else None
            new = (self.conn.execute(
                "SELECT COUNT(*) FROM cve_findings WHERE first_seen >= ?",
                (cutoff,)).fetchone()[0] if cutoff else total)
            systems = set()
            for r in self.conn.execute(
                    "SELECT systems FROM cve_findings").fetchall():
                try:
                    systems.update(json.loads(r["systems"] or "[]"))
                except (TypeError, ValueError):
                    pass
        return {"total": total, "new": new, "systems": len(systems)}

    # -- user access ------------------------------------------------------------

    def users_list(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, username, role, must_change, created_at,"
                " last_login FROM users ORDER BY created_at").fetchall()
        return [dict(r) for r in rows]

    def user_get(self, username: str) -> dict | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM users WHERE username=?",
                (username,)).fetchone()
        return dict(row) if row else None

    def user_add(self, username: str, pw_hash: str, role: str,
                 must_change: int = 0) -> str:
        import uuid
        uid = uuid.uuid4().hex[:12]
        with self.lock:
            self.conn.execute(
                "INSERT INTO users (id, username, pw, role, must_change,"
                " created_at) VALUES (?,?,?,?,?,?)",
                (uid, username, pw_hash, role, must_change, time.time()))
            self.conn.commit()
        return uid

    def user_set_pw(self, username: str, pw_hash: str):
        with self.lock:
            self.conn.execute(
                "UPDATE users SET pw=?, must_change=0 WHERE username=?",
                (pw_hash, username))
            self.conn.commit()

    def user_set_role(self, username: str, role: str):
        with self.lock:
            self.conn.execute("UPDATE users SET role=? WHERE username=?",
                              (role, username))
            self.conn.commit()

    def user_delete(self, username: str):
        with self.lock:
            self.conn.execute("DELETE FROM users WHERE username=?",
                              (username,))
            self.conn.commit()

    def user_touch_login(self, username: str):
        with self.lock:
            self.conn.execute("UPDATE users SET last_login=? WHERE username=?",
                              (time.time(), username))
            self.conn.commit()

    # -- inference engine registry (add/remove from the UI) ----------------------

    def llm_engines_list(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, cfg, enabled, ts FROM llm_engines ORDER BY ts"
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["cfg"] = json.loads(d["cfg"])
            except (TypeError, ValueError):
                d["cfg"] = {}
            out.append(d)
        return out

    def llm_engine_upsert(self, engine_id: str, cfg: dict, enabled: int = 1):
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO llm_engines (id, cfg, enabled, ts)"
                " VALUES (?,?,?,?)",
                (engine_id, json.dumps(cfg), enabled, time.time()))
            self.conn.commit()

    def llm_engine_delete(self, engine_id: str):
        with self.lock:
            self.conn.execute("DELETE FROM llm_engines WHERE id=?",
                              (engine_id,))
            self.conn.commit()

    def latest_host_findings(self, address: str) -> dict | None:
        """Severity counts for one host address from the most recent
        completed scan that covered it (scan hosts are stored as addresses)."""
        with self.lock:
            row = self.conn.execute(
                "SELECT h.*, s.finished_at FROM hosts h JOIN scans s"
                " ON s.id=h.scan_id WHERE h.address=? AND s.status='completed'"
                " ORDER BY s.finished_at DESC LIMIT 1", (address,)).fetchone()
        return dict(row) if row else None

    def infra_rows(self, since_load: float, since_temp: float,
                   bucket: int = 300) -> dict:
        """Rows needed for fleet infra-issue computation (read-only).

        latest: newest metric per system (disk usage now).
        load:   per-system CPU/RAM averages over the load window.
        temps:  one sample per system per `bucket` seconds inside the temp
                window (ROW_NUMBER keeps the first row of each bucket).
        """
        with self.lock:
            latest = self.conn.execute(
                "SELECT m.system_id, m.disk_pct FROM metrics m"
                " WHERE m.ts = (SELECT MAX(ts) FROM metrics"
                "               WHERE system_id = m.system_id)").fetchall()
            load = self.conn.execute(
                "SELECT system_id, AVG(cpu) cpu_avg, AVG(mem_pct) mem_avg,"
                " COUNT(*) n FROM metrics WHERE ts >= ? GROUP BY system_id",
                (since_load,)).fetchall()
            temps = self.conn.execute(
                "SELECT system_id, sensors FROM ("
                "  SELECT system_id, sensors,"
                "         ROW_NUMBER() OVER (PARTITION BY system_id,"
                "                            CAST(ts / ? AS INTEGER)"
                "                            ORDER BY ts) rn"
                "  FROM metrics WHERE ts >= ?)"
                " WHERE rn = 1", (bucket, since_temp)).fetchall()
        return {"latest": [dict(r) for r in latest],
                "load": [dict(r) for r in load],
                "temps": [dict(r) for r in temps]}

    def insert_metric(self, system_id: str, m: dict):
        with self.lock:
            self.conn.execute(
                "INSERT INTO metrics (system_id,ts,cpu,load1,load5,load15,mem_pct,mem_used_mb,"
                " mem_total_mb,swap_used_mb,disk_pct,net_rx_kbps,net_tx_kbps,temp_max,sensors,"
                " uptime_sec) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (system_id, m["ts"], m.get("cpu"), m.get("load1"), m.get("load5"),
                 m.get("load15"), m.get("mem_pct"), m.get("mem_used_mb"), m.get("mem_total_mb"),
                 m.get("swap_used_mb"), m.get("disk_pct"), m.get("net_rx_kbps"),
                 m.get("net_tx_kbps"), m.get("temp_max"), json.dumps(m.get("sensors") or []),
                 m.get("uptime_sec")))
            self.conn.commit()

    def metrics_range(self, system_id: str, since_ts: float) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT ts,cpu,load1,mem_pct,mem_used_mb,disk_pct,net_rx_kbps,net_tx_kbps,"
                " temp_max,sensors,uptime_sec FROM metrics WHERE system_id=? AND ts>=?"
                " ORDER BY ts",
                (system_id, since_ts)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["sensors"] = json.loads(d.pop("sensors") or "[]")
            out.append(d)
        return out

    def metrics_hourly(self, system_id: str, since_ts: float) -> list[dict]:
        with self.lock:
            rows = [dict(r) for r in self.conn.execute(
                "SELECT hour*3600 ts,cpu_avg,cpu_max,mem_avg,mem_max,temp_avg,temp_max,"
                " net_max,samples FROM metrics_hourly WHERE system_id=? AND hour*3600>=?"
                " ORDER BY hour", (system_id, since_ts))]
        return rows

    def rollup_and_purge(self, system_id: str, retain_sec: float) -> None:
        """Fold metrics older than the retention window into hourly aggregates,
        then delete them (fast data: last 24h; hourly history: kept forever)."""
        cutoff = time.time() - retain_sec
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO metrics_hourly"
                " (system_id,hour,cpu_avg,cpu_max,mem_avg,mem_max,temp_avg,temp_max,net_max,samples)"
                " SELECT system_id, CAST(ts/3600 AS INTEGER), AVG(cpu), MAX(cpu), AVG(mem_pct),"
                " MAX(mem_pct), AVG(temp_max), MAX(temp_max),"
                " MAX(MAX(net_rx_kbps,net_tx_kbps)), COUNT(*)"
                " FROM metrics WHERE system_id=? AND ts<? GROUP BY system_id, CAST(ts/3600 AS INTEGER)",
                (system_id, cutoff))
            self.conn.execute("DELETE FROM metrics WHERE system_id=? AND ts<?",
                              (system_id, cutoff))
            self.conn.commit()

    def insert_smart(self, system_id: str, data: dict):
        with self.lock:
            self.conn.execute(
                "INSERT INTO smart_snapshots (system_id,ts,data) VALUES (?,?,?)",
                (system_id, time.time(), json.dumps(data, default=str)))
            # keep the last 40 snapshots per system
            self.conn.execute(
                "DELETE FROM smart_snapshots WHERE system_id=? AND id NOT IN"
                " (SELECT id FROM smart_snapshots WHERE system_id=? ORDER BY ts DESC LIMIT 40)",
                (system_id, system_id))
            self.conn.commit()

    def latest_smart(self, system_id: str) -> dict | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT ts,data FROM smart_snapshots WHERE system_id=?"
                " ORDER BY ts DESC LIMIT 1", (system_id,)).fetchone()
        if not row:
            return None
        return {"ts": row["ts"], "data": json.loads(row["data"])}

    # -- reads ---------------------------------------------------------------

    def get_scan(self, scan_id: str) -> dict | None:
        with self.lock:
            scan = self.conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            if not scan:
                return None
            hosts = [dict(r) for r in self.conn.execute(
                "SELECT * FROM hosts WHERE scan_id=? ORDER BY risk_score DESC, address", (scan_id,))]
            findings = [dict(r) for r in self.conn.execute(
                "SELECT * FROM findings WHERE scan_id=? ORDER BY"
                " CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2"
                " WHEN 'low' THEN 3 ELSE 4 END, host, port", (scan_id,))]
        scan = dict(scan)
        scan["targets"] = json.loads(scan["targets"])
        scan["opts"] = json.loads(scan["opts"] or "{}")
        scan["credential_ids"] = json.loads(scan.get("credential_ids") or "[]")
        for f in findings:
            f["references"] = json.loads(f.pop("refs") or "[]")
        return {"scan": scan, "hosts": hosts, "findings": findings}

    def stats(self) -> dict:
        with self.lock:
            totals = dict(self.conn.execute(
                "SELECT status, COUNT(*) c FROM scans GROUP BY status").fetchall())
            sev_counts = dict(self.conn.execute(
                "SELECT severity, COUNT(*) c FROM findings GROUP BY severity").fetchall())
            top_plugins = [dict(r) for r in self.conn.execute(
                "SELECT plugin_id, name, severity, COUNT(*) c FROM findings"
                " GROUP BY plugin_id ORDER BY c DESC LIMIT 10")]
            scans = self.conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
            hosts = self.conn.execute("SELECT COUNT(*) c FROM hosts WHERE status='up'").fetchone()["c"]
        return {"scans_by_status": totals, "severity_counts": sev_counts,
                "top_plugins": top_plugins, "total_scans": scans, "hosts_up": hosts}

    # -- llm engine metrics -----------------------------------------------------

    def llm_insert_metric(self, host: str, m: dict):
        with self.lock:
            self.conn.execute(
                "INSERT INTO llm_metrics (host,ts,up,service,model,port,busy,queued,tok_s,"
                " probe_ms,probe_tokens,gpu_util,gpu_vram_used,gpu_vram_total,cpu,mem_used,"
                " mem_total,disk_used,disk_total,prompt_delta,gen_delta,req_delta,note)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (host, m["ts"], m.get("up"), m.get("service"), m.get("model"),
                 m.get("port"), m.get("busy"), m.get("queued"), m.get("tok_s"),
                 m.get("probe_ms"), m.get("probe_tokens"), m.get("gpu_util"),
                 m.get("gpu_vram_used"), m.get("gpu_vram_total"), m.get("cpu"),
                 m.get("mem_used"), m.get("mem_total"), m.get("disk_used"),
                 m.get("disk_total"), m.get("prompt_delta", 0), m.get("gen_delta", 0),
                 m.get("req_delta", 0), m.get("note", "")))
            self.conn.commit()

    def llm_last(self, host: str) -> dict | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM llm_metrics WHERE host=? ORDER BY ts DESC LIMIT 1",
                (host,)).fetchone()
            if not row:
                return None
            d = dict(row)
            if d.get("tok_s") is None:
                fb = self.conn.execute(
                    "SELECT tok_s, probe_ms, probe_tokens FROM llm_metrics"
                    " WHERE host=? AND tok_s IS NOT NULL ORDER BY ts DESC LIMIT 1",
                    (host,)).fetchone()
                if fb:
                    d.update(fb)
        return d

    def llm_range(self, host: str, since_ts: float) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT ts,up,busy,queued,tok_s,gpu_util,gpu_vram_used,gpu_vram_total,"
                " cpu,mem_used,mem_total,disk_used,disk_total,gen_delta,prompt_delta,"
                " req_delta FROM llm_metrics WHERE host=? AND ts>=? ORDER BY ts",
                (host, since_ts)).fetchall()]

    def llm_hourly_range(self, host: str, since_ts: float) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT hour*3600 AS ts,samples,up_frac,tok_s_avg,tok_s_max,cpu_avg,"
                " mem_avg,gpu_avg,vram_avg,gen_sum,prompt_sum,req_sum"
                " FROM llm_hourly WHERE host=? AND hour*3600>=? ORDER BY hour",
                (host, since_ts)).fetchall()]

    def llm_totals(self, host: str, since_ts: float) -> dict:
        """Token/request totals over a window: raw rows (kept ~24h) plus hourly
        rows for hours fully older than the raw window (no double count)."""
        raw_floor = max(since_ts, time.time() - RETENTION_LLM_RAW)
        with self.lock:
            raw = self.conn.execute(
                "SELECT COALESCE(SUM(gen_delta),0) g, COALESCE(SUM(prompt_delta),0) p,"
                " COALESCE(SUM(req_delta),0) r FROM llm_metrics WHERE host=? AND ts>=?",
                (host, raw_floor)).fetchone()
            hrs = self.conn.execute(
                "SELECT COALESCE(SUM(gen_sum),0) g, COALESCE(SUM(prompt_sum),0) p,"
                " COALESCE(SUM(req_sum),0) r FROM llm_hourly"
                " WHERE host=? AND hour*3600>=? AND hour*3600<?",
                (host, since_ts, time.time() - RETENTION_LLM_RAW)).fetchone()
        return {"gen": raw["g"] + hrs["g"], "prompt": raw["p"] + hrs["p"],
                "req": raw["r"] + hrs["r"]}

    def llm_rollup_purge(self, retain_sec: float) -> None:
        """Fold llm raw samples older than 24h into hourly aggregates (kept 30d)."""
        cutoff = time.time() - retain_sec
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO llm_hourly"
                " (host,hour,samples,up_frac,tok_s_avg,tok_s_max,cpu_avg,mem_avg,"
                " gpu_avg,vram_avg,prompt_sum,gen_sum,req_sum)"
                " SELECT host, CAST(ts/3600 AS INTEGER), COUNT(*), AVG(up),"
                " AVG(tok_s), MAX(tok_s), AVG(cpu), AVG(mem_used*100.0/NULLIF(mem_total,0)),"
                " AVG(gpu_util), AVG(gpu_vram_used), SUM(prompt_delta), SUM(gen_delta),"
                " SUM(req_delta)"
                " FROM llm_metrics WHERE ts<? GROUP BY host, CAST(ts/3600 AS INTEGER)",
                (cutoff,))
            self.conn.execute("DELETE FROM llm_metrics WHERE ts<?", (cutoff,))
            self.conn.execute("DELETE FROM llm_hourly WHERE hour*3600<?",
                              (time.time() - 30 * 86400,))
            self.conn.commit()
