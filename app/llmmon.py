"""Inference-engine monitor (per-engine): live engine stats via HTTP
(/health + /status + a tiny tok/s probe), per-VM CPU/RAM via the PVE API and
GPU + disk via read-only SSH. Only outbound traffic; the sole "write" to the
engines is a 64-token probe generation when idle.

Tokens are observed, not exported by the engines (neither Strata nor Basalt
exposes cumulative counters): each finished request is detected via /status
signature changes, so counters start when Sentry starts and may miss requests
that complete fully between two 10s polls with identical token counts.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import ssl
import time
import urllib.error
import urllib.request

log = logging.getLogger("llmmon")

# No built-in engines ship with Sentry — add yours on the AI Inference page
# (＋ Add engine), or seed a JSON file via SENTRY_LLM_ENGINES=/path/to.json.
_DEFAULT: list[dict] = []


def default_engines() -> list[dict]:
    """Built-in engine defaults (empty in a clean install; add engines via the UI)."""
    return [dict(c) for c in _DEFAULT]


def load_engines(db=None) -> list[dict]:
    """DB registry first (UI add/remove); env file; built-in defaults."""
    if db is not None:
        try:
            rows = [r for r in db.llm_engines_list() if r.get("enabled", 1)]
            cfgs = [r["cfg"] for r in rows if isinstance(r.get("cfg"), dict)]
            if cfgs:
                return cfgs
        except Exception as exc:  # noqa: BLE001
            log.warning("llmmon: DB registry read failed (%s), falling back", exc)
    path = os.environ.get("SENTRY_LLM_ENGINES", "")
    if path:
        try:
            return json.loads(open(path).read())
        except Exception as exc:  # noqa: BLE001
            log.warning("llmmon: bad SENTRY_LLM_ENGINES=%s (%s), using defaults", path, exc)
    return default_engines()


PVE_BASE = os.environ.get("SENTRY_PVE_URL", "")
SSH_USER = os.environ.get("SENTRY_SSH_USER", "monitor")
POLL_SEC = 10
GPU_SEC = 60
PROBE_SEC = 60
RETAIN_RAW_SEC = 24 * 3600

GPU_CMDS = {
    "nvidia": "nvidia-smi --query-gpu=utilization.gpu,memory.used,memory.total "
              "--format=csv,noheader,nounits 2>&1",
    "amd": "rocm-smi --showuse --showmeminfo vram 2>&1",
}
DISK_CMD = "echo __DF__; df -B1 -P 2>/dev/null"


def _http_json(method: str, url: str, headers: dict | None = None,
               body: dict | None = None, timeout: float = 8) -> dict:
    data = None
    req = urllib.request.Request(url, method=method, data=None)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    ctx = None
    if url.startswith("https"):
        # Scoped trade-off (documented in README): engine/PVE status probes
        # typically target self-signed HTTPS endpoints on a trusted LAN, so
        # certificate verification is deliberately off by default. Operators
        # who want verification point SSL_CERT_FILE at a CA bundle. This
        # context is used only on the https:// probe path below.
        cafile = os.environ.get("SSL_CERT_FILE", "")
        ctx = (ssl.create_default_context(cafile=cafile) if cafile
               else ssl._create_unverified_context())
    with urllib.request.urlopen(req, data, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def parse_amd_gpu(out: str) -> dict:
    """rocm-smi --showuse --showmeminfo vram -> {gpu_util, gpu_vram_used/total (B)}"""
    m = {}
    used = re.search(r"VRAM Total Used Memory \(B\):\s*([\d.eE+]+)", out)
    total = re.search(r"VRAM Total Memory \(B\):\s*([\d.eE+]+)", out)
    util = re.search(r"GPU use \(%\):\s*([\d.]+)", out)
    if used:
        m["gpu_vram_used"] = float(used.group(1))
    if total:
        m["gpu_vram_total"] = float(total.group(1))
    if util:
        m["gpu_util"] = float(util.group(1))
    return m


def parse_nvidia_gpu(out: str) -> dict:
    """nvidia-smi csv,noheader: '45, 8500, 16380' (%, MiB, MiB)"""
    line = next((l for l in out.splitlines() if "," in l), "")
    parts = [p.strip() for p in line.split(",")]
    if len(parts) < 3:
        return {}
    try:
        return {"gpu_util": float(parts[0]),
                "gpu_vram_used": float(parts[1]) * 1024 * 1024,
                "gpu_vram_total": float(parts[2]) * 1024 * 1024}
    except ValueError:
        return {}


def parse_df(out: str) -> dict:
    """df -B1 -P output -> most-used real filesystem {disk_used, disk_total, disk_pct}"""
    best = {}
    for line in out.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 6 or cols[0].startswith(("tmpfs", "udev", "overlay-on")):
            continue
        try:
            total, used, pct = float(cols[1]), float(cols[2]), float(cols[4].rstrip("%"))
        except ValueError:
            continue
        if total > 0 and pct >= best.get("disk_pct", -1):
            best = {"disk_used": used, "disk_total": total, "disk_pct": pct}
    return best


def parse_pve_latest(points: list[dict]) -> dict:
    """PVE rrddata list -> newest non-null cpu/mem values."""
    out = {}
    for p in reversed(points or []):
        for src, dst in (("cpu", "cpu"), ("mem", "mem_used"), ("maxmem", "mem_total")):
            if dst not in out and p.get(src) is not None:
                out[dst] = p[src] * 100 if src == "cpu" else float(p[src])
        if len(out) == 3:
            break
    return out


class EngineMonitor:
    """One engine host: engine HTTP + GPU/disk SSH + PVE VM stats."""

    def __init__(self, cfg: dict, db):
        self.cfg = cfg
        self.db = db
        self.active_port: int | None = None
        self.service = ""
        self.model = ""
        self.seen_sig: tuple | None = None  # first-seen signature is a baseline, not counted
        self.pending = {"prompt": 0, "gen": 0, "req": 0}
        self.probe_active = False
        self.last_probe = 0.0
        self.last_gpu = 0.0
        self.gpu_cache: dict = {}
        self.ssh = None
        self.note = ""

    # -- engine HTTP -----------------------------------------------------------

    def _key(self, port: int) -> str:
        for p in self.cfg["ports"]:
            if p["port"] == port:
                return os.environ.get(p["key_env"], "")
        return ""

    def probe_engine_http(self) -> dict:
        """Find the live port (health is unauth), then read /status with its key."""
        m: dict = {}
        candidates = ([self.active_port] if self.active_port else []) + \
                     [p["port"] for p in self.cfg["ports"] if p["port"] != self.active_port]
        for port in candidates:
            try:
                h = _http_json("GET", f"http://{self.cfg['host']}:{port}/health", timeout=4)
                if h.get("status") == "ok":
                    self.active_port = port
                    self.service = h.get("service", "?")
                    self.model = h.get("model", "?")
                    m = {"up": 1, "port": port, "service": self.service, "model": self.model}
                    break
            except Exception:  # noqa: BLE001
                continue
        if not m:
            self.active_port = None
            return {"up": 0, "service": "", "model": ""}
        try:
            s = _http_json("GET", f"http://{self.cfg['host']}:{self.active_port}/status",
                           headers={"Authorization": f"Bearer {self._key(self.active_port)}"},
                           timeout=6)
            m["busy"] = 1 if s.get("busy") else 0
            m["queued"] = s.get("queued")
            self.account(s)
        except Exception as exc:  # noqa: BLE001
            self.note = f"status: {type(exc).__name__}"
        return m

    def account(self, s: dict) -> None:
        """Detect newly completed requests from /status signatures (skipped while a
        probe runs — probe tokens are recorded separately)."""
        if self.probe_active or s.get("busy"):
            return
        prompt, gen = int(s.get("prompt_tokens") or 0), int(s.get("generated") or 0)
        if prompt <= 0 and gen <= 0:
            return
        sig = (s.get("path", ""), prompt, gen)
        if self.seen_sig is None:
            self.seen_sig = sig  # pre-existing request: baseline only
            return
        if sig != self.seen_sig:
            self.seen_sig = sig
            self.pending["prompt"] += prompt
            self.pending["gen"] += gen
            self.pending["req"] += 1

    def run_probe(self) -> dict:
        """Small 64-token generation; wall-clock tok/s (includes prompt read)."""
        t0 = time.time()
        body = {"model": self.model or "default", "max_tokens": 64, "temperature": 0.0,
                "stream": False,
                "messages": [{"role": "user",
                              "content": "Reply with the numbers 1 to 40 separated by commas, nothing else."}]}
        r = _http_json("POST", f"http://{self.cfg['host']}:{self.active_port}/v1/chat/completions",
                       headers={"Authorization": f"Bearer {self._key(self.active_port)}"},
                       body=body, timeout=150)
        elapsed = time.time() - t0
        usage = r.get("usage") or {}
        gen_tokens = int(usage.get("completion_tokens") or 0)
        if not gen_tokens:
            txt = ((r.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            gen_tokens = max(1, len(txt) // 3)
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        self.pending["prompt"] += prompt_tokens
        self.pending["gen"] += gen_tokens
        self.pending["req"] += 1
        return {"tok_s": round(gen_tokens / max(elapsed, 0.001), 2),
                "probe_ms": int(elapsed * 1000), "probe_tokens": gen_tokens}

    # -- SSH (GPU + disk) --------------------------------------------------------

    def ssh_exec(self, cmd: str, timeout: int = 20) -> str:
        import paramiko
        # SSH password for the GPU/disk reads. SENTRY_SSH_PASSWORD is the
        # documented name; LAB_USER_PASSWORD is still read as a fallback for
        # older env files.
        ssh_password = (os.environ.get("SENTRY_SSH_PASSWORD")
                        or os.environ.get("LAB_USER_PASSWORD", ""))
        conn_kwargs = {"username": SSH_USER, "look_for_keys": False,
                       "allow_agent": False, "timeout": 8,
                       "password": ssh_password}
        for attempt in (1, 2):
            try:
                if not self.ssh:
                    c = paramiko.SSHClient()
                    c.load_system_host_keys()
                    # Warn (don't auto-trust) on unknown host keys, matching
                    # the audit path in osscan/ssh_audit.py.
                    c.set_missing_host_key_policy(paramiko.WarningPolicy())
                    c.connect(self.cfg["ssh_host"], **conn_kwargs)
                    self.ssh = c
                _, out, _err = self.ssh.exec_command(cmd, timeout=timeout)
                return out.read().decode("utf-8", "replace")
            except Exception as exc:  # noqa: BLE001
                if self.ssh:
                    try:
                        self.ssh.close()
                    except Exception:  # noqa: BLE001
                        pass
                    self.ssh = None
                if attempt == 2:
                    self.note = f"ssh: {type(exc).__name__}"
        return ""

    def gpu_and_disk(self) -> dict:
        kind = self.cfg.get("gpu", "amd")
        out = self.ssh_exec(GPU_CMDS[kind] + "; " + DISK_CMD, timeout=25)
        if not out:
            return {}
        gpu_part, _, disk_part = out.partition("__DF__")
        m = (parse_amd_gpu if kind == "amd" else parse_nvidia_gpu)(gpu_part)
        m.update(parse_df(disk_part))
        if m:
            self.gpu_cache = m
        return self.gpu_cache

    # -- cycle ---------------------------------------------------------------------

    def one_cycle(self, pve_stats: dict) -> dict:
        ts = time.time()
        m = {"ts": ts}
        m.update(self.probe_engine_http())
        if ts - self.last_gpu >= GPU_SEC:
            self.last_gpu = ts
            m.update(self.gpu_and_disk())
        else:
            m.update(self.gpu_cache)
        m.update(pve_stats)
        if (m.get("up") and not m.get("busy") and self.active_port
                and time.time() - self.last_probe >= PROBE_SEC):
            self.last_probe = ts
            self.probe_active = True
            try:
                m.update(self.run_probe())
            except Exception as exc:  # noqa: BLE001
                self.note = f"probe: {type(exc).__name__}"
            finally:
                self.probe_active = False
        m["prompt_delta"] = self.pending["prompt"]
        m["gen_delta"] = self.pending["gen"]
        m["req_delta"] = self.pending["req"]
        self.pending = {"prompt": 0, "gen": 0, "req": 0}
        m["note"] = self.note or m.get("note", "")
        self.note = ""
        return m


class LlmMonitorManager:
    def __init__(self, db):
        self.db = db
        self.engines = [EngineMonitor(cfg, db) for cfg in load_engines(db)]
        self.tasks: list[asyncio.Task] = []

    def reload(self):
        """Rebuild engine monitors from the DB registry (UI add/remove).

        Safe between cycles: the running loop iterates the old list object
        until the next cycle picks up the new one.
        """
        self.engines = [EngineMonitor(cfg, self.db) for cfg in load_engines(self.db)]

    def start(self):
        if not self.tasks:
            self.tasks = [asyncio.create_task(self._loop())]

    def stop(self):
        for t in self.tasks:
            t.cancel()
        self.tasks = []

    async def _loop(self):
        while True:
            try:
                pve = await asyncio.to_thread(self._pve_all)
                for eng in self.engines:
                    m = await asyncio.to_thread(eng.one_cycle, pve.get(eng.cfg["id"], {}))
                    self.db.llm_insert_metric(eng.cfg["id"], m)
                await asyncio.to_thread(self.db.llm_rollup_purge, RETAIN_RAW_SEC)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 — never take the scanner UI down
                log.exception("llmmon cycle failed")
            await asyncio.sleep(POLL_SEC)

    def _pve_all(self) -> dict:
        tok = os.environ.get("SENTRY_PVE_TOKEN", "")
        if not tok or "!" not in tok:
            return {}
        user_tok, _, secret = tok.rpartition("!")
        hdr = {"Authorization": f"PVEAPIToken={user_tok}={secret}"}
        out = {}
        for eng in self.engines:
            pve = eng.cfg.get("pve") or {}
            try:
                pts = _http_json("GET",
                                 f"{PVE_BASE}/nodes/{pve['node']}/qemu/{pve['vmid']}"
                                 "/rrddata?timeframe=hour", headers=hdr, timeout=8)
                out[eng.cfg["id"]] = parse_pve_latest(pts.get("data") or [])
            except Exception as exc:  # noqa: BLE001
                eng.note = f"pve: {type(exc).__name__}"
        return out

    # -- on-demand probe from the API ----------------------------------------

    async def probe_now(self, host_id: str) -> dict:
        for eng in self.engines:
            if eng.cfg["id"] == host_id:
                if not eng.active_port:
                    await asyncio.to_thread(eng.probe_engine_http)
                    if not eng.active_port:
                        raise RuntimeError("engine is not reachable")
                eng.last_probe = time.time()
                eng.probe_active = True
                try:
                    return await asyncio.to_thread(eng.run_probe)
                finally:
                    eng.probe_active = False
        raise KeyError(host_id)

    def summary(self) -> list[dict]:
        now = time.time()
        day_start = now - (now % 86400)
        out = []
        for eng in self.engines:
            hid = eng.cfg["id"]
            out.append({
                "id": hid, "label": eng.cfg["label"], "subtitle": eng.cfg.get("subtitle", ""),
                "active_port": eng.active_port, "service": eng.service, "model": eng.model,
                "last": self.db.llm_last(hid),
                "tokens_today": self.db.llm_totals(hid, day_start),
                "tokens_30d": self.db.llm_totals(hid, now - 30 * 86400),
            })
        return out
