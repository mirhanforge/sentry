"""Sentry — web vulnerability scanner. FastAPI application and REST API."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import (FileResponse, JSONResponse, RedirectResponse,
                               StreamingResponse)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

from . import auth

from . import report
from .alerts import AlertManager
from .db import DB
from .engine import ScanManager
from .llmmon import LlmMonitorManager, default_engines
from .monitor import MonitorManager
from .notify import Notifier
from .patchmon import PatchManager, compute_overview
from .cvecheck import CVEChecker
from .scanner.net import PORT_PROFILES, parse_port_spec
from . import crossbench_proxy
from .crossbench_proxy import router as crossbench_router

BASE_DIR = Path(__file__).parent
# SENTRY_DATA_DIR overrides the data location (tests use it to stay hermetic).
DATA_DIR = Path(os.environ.get("SENTRY_DATA_DIR") or (BASE_DIR.parent / "data"))
DATA_DIR.mkdir(exist_ok=True)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

app = FastAPI(title="Sentry", description="Web-based vulnerability scanner", version="1.0")
db = DB(str(DATA_DIR / "sentry.db"))
PLUGINS = json.loads((BASE_DIR / "plugins" / "signatures.json").read_text())["plugins"]
manager = ScanManager(db, PLUGINS)
notifier = Notifier(DATA_DIR / "notify.json")
alerts = AlertManager(db, notifier)
monitor = MonitorManager(db, alerts)
llmmon = LlmMonitorManager(db)
patchmon = PatchManager(db)
cvecheck = CVEChecker(db)

# -- user access: session secret + auth middleware ---------------------------
SESSION_SECRET = auth.load_signing_key(DATA_DIR)
crossbench_proxy.set_secret(SESSION_SECRET)

# Server-side enforcement of the forced first-login password change: while a
# user's row has must_change=1, everything except the remediation surface stays
# closed. Allowed: the SPA shell (so the forced-change UI can load), /api/me
# (the UI reads the flag from it), the user's own password-change route, and —
# for admins, whose bootstrap account is the one case must_change is ever set —
# the users list (the banner and "change my password" form live in that view).
# /login, /logout, /api/health and static assets are already exempt above.
_MUST_CHANGE_ALLOWED = {"/", "/index.html", "/api/me"}


def _must_change_permitted(path: str, payload: dict) -> bool:
    if path in _MUST_CHANGE_ALLOWED:
        return True
    if path == f"/api/users/{payload.get('u', '')}/password":
        return True
    if path == "/api/users" and payload.get("r") == "admin":
        return True
    return False


class AuthMiddleware(BaseHTTPMiddleware):
    """Every route requires a valid session cookie except the exempt set."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if (path in auth.AUTH_EXEMPT_EXACT
                or path in auth.AUTH_EXEMPT_FILES
                or path.startswith(auth.AUTH_EXEMPT_PREFIX)):
            return await call_next(request)
        payload = auth.read_session(request.cookies.get(auth.SESSION_COOKIE),
                                    SESSION_SECRET)
        if payload is None:
            if path.startswith("/api/"):
                return JSONResponse({"error": "auth required"},
                                    status_code=401)
            return RedirectResponse("/login", status_code=302)
        request.state.user = payload.get("u", "")
        request.state.role = payload.get("r", "user")
        if not _must_change_permitted(path, payload):
            user = db.user_get(payload.get("u", ""))
            if user and user.get("must_change"):
                return JSONResponse({"error": "password change required"},
                                    status_code=403)
        return await call_next(request)


app.add_middleware(AuthMiddleware)


def _session_of(request: Request) -> dict | None:
    return auth.read_session(request.cookies.get(auth.SESSION_COOKIE),
                             SESSION_SECRET)


def _require_admin(request: Request) -> dict:
    payload = _session_of(request)
    if payload is None:
        raise HTTPException(401, "auth required")
    if payload.get("r") != "admin":
        raise HTTPException(403, "admin role required")
    return payload


@app.on_event("startup")
async def _start_monitor():
    auth.ensure_first_user(db, os.environ.get("SENTRY_ADMIN_PASSWORD", ""))
    if not db.llm_engines_list():
        for cfg in default_engines():
            db.llm_engine_upsert(cfg["id"], cfg)
    alerts.seed()
    monitor.start_all()
    llmmon.start()
    patchmon.start()
    await patchmon.reconcile_interrupted()
    cvecheck.start()
    await cvecheck.reconcile_interrupted()
    await alerts.startup_digest()


class ScanRequest(BaseModel):
    name: str = ""
    targets: str = Field(..., description="IPs / hostnames / CIDRs, comma or newline separated")
    port_profile: str = "top100"
    custom_ports: str = ""
    timeout: float = Field(1.0, ge=0.2, le=10)
    concurrency: int = Field(800, ge=10, le=5000)
    active_probes: bool = True
    max_hosts: int = Field(256, ge=1, le=1024)
    credential_ids: list[str] = Field(default_factory=list)


class CredentialRequest(BaseModel):
    name: str = Field(..., min_length=1)
    type: str = Field(..., pattern="^(ssh|winrm)$")
    host_pattern: str = ""  # fnmatch CSV, empty = all hosts
    port: int | None = None
    username: str = Field(..., min_length=1)
    password: str = ""
    private_key: str = ""
    transport: str = ""  # winrm: "" | "ssl" | "ntlm"


@app.post("/api/scans")
async def create_scan(req: ScanRequest):
    if req.port_profile == "custom":
        try:
            ports = parse_port_spec(req.custom_ports)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    else:
        profile = PORT_PROFILES.get(req.port_profile)
        if not profile:
            raise HTTPException(400, f"unknown port profile: {req.port_profile}")
        ports = profile[1]
    if not ports:
        raise HTTPException(400, "empty port list")
    opts = {"timeout": req.timeout, "concurrency": req.concurrency,
            "active_probes": req.active_probes, "max_hosts": req.max_hosts,
            "credential_ids": req.credential_ids}
    try:
        scan_id, targets = manager.create(
            req.name or f"scan-{int(__import__('time').time())}", req.targets, ports,
            req.port_profile, opts)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(422, str(exc))
    return {"id": scan_id, "hosts": len(targets), "ports": len(ports)}


@app.get("/api/scans")
def list_scans():
    return db.list_scans()


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    full = db.get_scan(scan_id)
    if not full:
        raise HTTPException(404, "scan not found")
    return full


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str):
    if not db.delete_scan(scan_id):
        raise HTTPException(404, "scan not found")
    return {"ok": True}


@app.post("/api/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str):
    if not manager.cancel(scan_id):
        raise HTTPException(409, "scan is not running")
    return {"ok": True}


@app.get("/api/scans/{scan_id}/export")
def export_scan(scan_id: str, format: str = "json"):
    full = db.get_scan(scan_id)
    if not full:
        raise HTTPException(404, "scan not found")
    full["inventory"] = db.get_inventory(scan_id)
    body, media, ext = {
        "json": (report.export_json(full), "application/json", "json"),
        "csv": (report.export_csv(full), "text/csv", "csv"),
        "html": (report.export_html(full), "text/html", "html"),
    }.get(format, (None, None, None))
    if body is None:
        raise HTTPException(400, "format must be json|csv|html")
    return Response(body, media_type=media,
                    headers={"Content-Disposition":
                             f'attachment; filename="sentry-{scan_id}.{ext}"'})


@app.get("/api/plugins")
def list_plugins():
    return PLUGINS


@app.get("/api/profiles")
def list_profiles():
    return {k: {"label": v[0], "count": len(v[1])} for k, v in PORT_PROFILES.items()}


@app.get("/api/stats")
def stats():
    s = db.stats()
    s["plugin_count"] = len(PLUGINS)
    return s


# -- credentials -------------------------------------------------------------

@app.post("/api/credentials")
def create_credential(req: CredentialRequest):
    auth: dict = {}
    if req.type == "ssh":
        if req.private_key:
            auth["private_key"] = req.private_key
        else:
            auth["password"] = req.password
    else:  # winrm
        auth["password"] = req.password
        if req.transport:
            auth["transport"] = req.transport
    port = req.port or (22 if req.type == "ssh" else 5985)
    cred_id = db.create_cred(req.name, req.type, req.host_pattern, port,
                             req.username, auth)
    return {"id": cred_id, "ok": True}


@app.get("/api/credentials")
def list_credentials():
    return db.list_creds()


@app.delete("/api/credentials/{cred_id}")
def delete_credential(cred_id: str):
    if not db.delete_cred(cred_id):
        raise HTTPException(404, "credential not found")
    return {"ok": True}


@app.post("/api/credentials/{cred_id}/test")
def test_credential(request: Request, cred_id: str, host: str = ""):
    """Connectivity + auth test against a specific host (defaults to pattern/gateway guess)."""
    _require_admin(request)  # stored-credential operations are admin-only
    from .osscan import ssh_audit, winrm_audit

    cred = db.get_cred(cred_id)
    if not cred:
        raise HTTPException(404, "credential not found")
    target = host.strip()
    if not target:
        pattern = (cred.get("host_pattern") or "").split(",")[0].strip()
        if pattern and not any(c in pattern for c in "*?["):
            target = pattern
    if not target:
        raise HTTPException(422, "provide ?host=<ip> to test this credential")
    runtime = {**cred, "host": target}
    try:
        if cred["type"] == "ssh":
            return ssh_audit.ssh_connection_test(runtime)
        return winrm_audit.winrm_connection_test(runtime, target)
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


# -- inventory ----------------------------------------------------------------

@app.get("/api/scans/{scan_id}/inventory")
def scan_inventory(scan_id: str):
    if not db.get_scan(scan_id):
        raise HTTPException(404, "scan not found")
    return db.get_inventory(scan_id)


# -- systems / live monitoring -------------------------------------------------

class SystemRequest(BaseModel):
    name: str = Field(..., min_length=1)
    host: str = Field(..., min_length=1)
    port: int = 22
    credential_id: str = Field(..., min_length=1)


@app.get("/api/systems")
def list_systems():
    return db.list_systems()


@app.post("/api/systems")
async def create_system(req: SystemRequest):
    cred = db.get_cred(req.credential_id)
    if not cred:
        raise HTTPException(404, "credential not found")
    if cred["type"] != "ssh":
        raise HTTPException(422, "live monitoring currently supports SSH credentials")
    sid = db.create_system(req.name, req.host, req.port, req.credential_id)
    try:
        monitor.start(sid)
    except Exception:
        db.delete_system(sid)  # don't leave an orphan row that no task services
        raise HTTPException(500, "failed to start monitor task")
    return {"id": sid, "ok": True}


@app.delete("/api/systems/{system_id}")
async def delete_system(system_id: str):
    monitor.stop(system_id)
    if not db.delete_system(system_id):
        raise HTTPException(404, "system not found")
    return {"ok": True}


@app.post("/api/systems/{system_id}/toggle")
async def toggle_system(system_id: str):
    sysrow = db.get_system(system_id)
    if not sysrow:
        raise HTTPException(404, "system not found")
    enabled = 0 if sysrow["enabled"] else 1
    db.set_system(system_id, enabled=enabled)
    if enabled:
        monitor.start(system_id)
    else:
        monitor.stop(system_id)
        db.set_system(system_id, status="disabled")
        await alerts.host_status(system_id, "disabled")  # clears host alert state
    return {"ok": True, "enabled": enabled}


@app.post("/api/systems/{system_id}/reconnect")
async def reconnect_system(system_id: str):
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    monitor.stop(system_id)
    monitor.start(system_id)
    return {"ok": True}


@app.get("/api/systems/{system_id}/metrics")
def system_metrics(system_id: str, hours: float = 6):
    import time as _t
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    hours = max(0.25, min(hours, 24 * 365))
    since = _t.time() - hours * 3600
    if hours <= 24.1:
        return {"resolution": "raw", "points": db.metrics_range(system_id, since)}
    return {"resolution": "hourly", "points": db.metrics_hourly(system_id, since)}


@app.get("/api/systems/{system_id}/smart")
def system_smart(system_id: str):
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    return db.latest_smart(system_id) or {"ts": None, "data": None}


@app.get("/api/systems/{system_id}/stream")
async def system_stream(system_id: str):
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    q = monitor.subscribe(system_id)

    async def gen():
        try:
            yield 'event: hello\ndata: {"ok": true}\n\n'
            while True:
                try:
                    m = await asyncio.wait_for(q.get(), timeout=20)
                    yield f"data: {json.dumps(m, default=str)}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            monitor.unsubscribe(system_id, q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no",
                                      "Connection": "keep-alive"})


@app.get("/api/systems/{system_id}/docker")
def system_docker(system_id: str):
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    return db.get_system_docker(system_id) or {"ts": None, "daemon": "",
                                               "version": "", "containers": []}


# -- patch status (OS + Docker) ------------------------------------------------

@app.get("/api/overview")
def overview():
    """Dashboard KPIs: offline / needs-patching / medium+high vulns / SMART."""
    return compute_overview(db)


@app.get("/api/patches")
def patches_list():
    rows = {p["system_id"]: p for p in db.list_system_patches()}
    out = []
    for s in db.list_systems():
        out.append({"system": {k: s.get(k) for k in
                               ("id", "name", "host", "enabled", "status", "os_name")},
                    "patch": rows.get(s["id"])})
    return out


@app.get("/api/systems/{system_id}/patch")
def system_patch(system_id: str):
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    return db.get_system_patches(system_id) or {"system_id": system_id, "ts": 0}


@app.post("/api/systems/{system_id}/patch/check")
async def patch_check(system_id: str):
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    if patchmon.busy(system_id):
        raise HTTPException(409, "a patch job is already running for this system")
    try:
        await patchmon.start_check(system_id)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return {"ok": True, "state": "checking"}


@app.post("/api/systems/{system_id}/patch/install")
async def patch_install(system_id: str):
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    if patchmon.busy(system_id):
        raise HTTPException(409, "a patch job is already running for this system")
    try:
        await patchmon.start_install(system_id)
    except RuntimeError as exc:
        raise HTTPException(422, str(exc))
    return {"ok": True, "state": "installing"}


@app.post("/api/systems/{system_id}/patch/pull")
async def patch_pull(system_id: str):
    if not db.get_system(system_id):
        raise HTTPException(404, "system not found")
    if patchmon.busy(system_id):
        raise HTTPException(409, "a patch job is already running for this system")
    try:
        await patchmon.start_pull(system_id)
    except RuntimeError as exc:
        raise HTTPException(422, str(exc))
    return {"ok": True, "state": "pulling"}


@app.get("/api/cves")
def cves_list():
    """CVE findings against the fleet's installed packages (OSV.dev)."""
    job = db.cve_latest_job()
    return {"job": job,
            "cutoff": db.cve_done_cutoff(),
            "counts": db.cve_counts(),
            "findings": db.cve_list_findings()}


@app.post("/api/cves/check")
async def cves_check():
    if cvecheck.busy():
        raise HTTPException(409, "a CVE check is already running")
    try:
        await cvecheck.start_now()
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return {"ok": True, "state": "running"}


# -- failure alerts (docker / uptime / host notifications) ---------------------

class AlertConfigRequest(BaseModel):
    enabled: bool | None = None
    repeat_hours: float | None = Field(None, gt=0, le=168)
    bot_token: str = ""
    chat_id: str = ""


@app.get("/api/alerts")
def list_alerts(limit: int = 100):
    return db.list_alerts(limit)


@app.get("/api/alerts/config")
def alerts_config():
    return notifier.config()


@app.put("/api/alerts/config")
def update_alerts_config(req: AlertConfigRequest):
    return notifier.update(enabled=req.enabled, repeat_hours=req.repeat_hours,
                           bot_token=req.bot_token or None,
                           chat_id=req.chat_id or None)


@app.post("/api/alerts/test")
async def alerts_test():
    ok, err = await asyncio.to_thread(
        notifier.send,
        "🚨 Sentry alert test — if this reached you, failure notifications work.")
    return {"ok": ok, "error": err}


# -- inference engines ---------------------------------------------------------

@app.get("/api/llm/engines")
def llm_engines():
    return {"engines": llmmon.summary(), "ts": time.time()}


@app.get("/api/llm/metrics")
def llm_metrics(hours: float = 6, host: str = ""):
    hours = max(0.1, min(720.0, hours))
    since = time.time() - hours * 3600
    ids = [host] if host else [e.cfg["id"] for e in llmmon.engines]
    raw = hours <= 24
    out = {}
    for hid in ids:
        points = db.llm_range(hid, since) if raw else db.llm_hourly_range(hid, since)
        out[hid] = {"raw": raw, "points": points, "totals": db.llm_totals(hid, since)}
    return {"hours": hours, "engines": out}


@app.post("/api/llm/probe/{host_id}")
async def llm_probe(host_id: str):
    try:
        return await llmmon.probe_now(host_id)
    except KeyError:
        raise HTTPException(404, "unknown engine")
    except RuntimeError as exc:
        raise HTTPException(502, str(exc))


# -- user access (login / logout / user management) ----------------------------

class LoginRequest(BaseModel):
    username: str
    pw: str


@app.get("/api/health")
def api_health():
    """Unauthenticated liveness probe."""
    return {"ok": True, "app": "sentry", "ts": time.time()}


@app.get("/login")
def login_page():
    return FileResponse(BASE_DIR / "static" / "login.html")


@app.post("/login")
def login_submit(body: LoginRequest, request: Request):
    user = db.user_get(body.username.strip().lower())
    if not user or not auth.verify_password(body.pw, user["pw"]):
        raise HTTPException(401, "invalid username or password")
    db.user_touch_login(user["username"])
    token = auth.make_session(user["username"], user["role"], SESSION_SECRET)
    resp = JSONResponse({"ok": True,
                         "must_change": bool(user["must_change"])})
    resp.set_cookie(auth.SESSION_COOKIE, token, httponly=True,
                    samesite="lax", max_age=auth.SESSION_TTL,
                    secure=request.url.scheme == "https")
    return resp


@app.post("/logout")
def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(auth.SESSION_COOKIE)
    return resp


@app.get("/api/me")
def api_me(request: Request):
    payload = _session_of(request)
    if payload is None:
        raise HTTPException(401, "auth required")
    user = db.user_get(payload["u"]) or {}
    return {"username": payload["u"], "role": payload.get("r"),
            "must_change": bool(user.get("must_change"))}


class UserAddRequest(BaseModel):
    username: str
    pw: str
    role: str = "user"


@app.get("/api/users")
def users_list(request: Request):
    _require_admin(request)
    return {"users": db.users_list()}


@app.post("/api/users")
def users_add(request: Request, body: UserAddRequest):
    _require_admin(request)
    username = body.username.strip().lower()
    if not re.match(r"^[a-z0-9][a-z0-9_.-]{1,31}$", username):
        raise HTTPException(422, "username: 2-32 chars, lowercase letters/digits/._-")
    if len(body.pw) < 8:
        raise HTTPException(422, "password must be at least 8 characters")
    if body.role not in ("admin", "user"):
        raise HTTPException(422, "role must be admin or user")
    if db.user_get(username):
        raise HTTPException(409, "user already exists")
    db.user_add(username, auth.hash_password(body.pw), body.role)
    return {"ok": True, "username": username}


class PasswordRequest(BaseModel):
    pw: str


@app.post("/api/users/{username}/password")
def users_password(request: Request, username: str, body: PasswordRequest):
    payload = _session_of(request)
    if payload is None:
        raise HTTPException(401, "auth required")
    if username != payload["u"] and payload.get("r") != "admin":
        raise HTTPException(403, "you can only change your own password")
    if len(body.pw) < 8:
        raise HTTPException(422, "password must be at least 8 characters")
    if not db.user_get(username):
        raise HTTPException(404, "user not found")
    db.user_set_pw(username, auth.hash_password(body.pw))
    return {"ok": True}


@app.delete("/api/users/{username}")
def users_delete(request: Request, username: str):
    payload = _require_admin(request)
    if username == payload["u"]:
        raise HTTPException(422, "you cannot delete your own account")
    target = db.user_get(username)
    if not target:
        raise HTTPException(404, "user not found")
    if target["role"] == "admin":
        admins = [u for u in db.users_list() if u["role"] == "admin"]
        if len(admins) <= 1:
            raise HTTPException(422, "cannot remove the last admin")
    db.user_delete(username)
    return {"ok": True}


# -- inference engine registry (add/remove engines from the UI) ----------------

class EngineConfigRequest(BaseModel):
    id: str
    label: str = ""
    subtitle: str = ""
    host: str = ""
    ssh_host: str = ""
    gpu: str = "none"
    ports: list = Field(default_factory=list)
    pve: dict = Field(default_factory=dict)


@app.get("/api/llm/registry")
def llm_registry(request: Request):
    _require_admin(request)
    return {"engines": db.llm_engines_list()}


@app.post("/api/llm/registry")
def llm_registry_add(request: Request, body: EngineConfigRequest):
    _require_admin(request)
    eid = body.id.strip().lower()
    if not re.match(r"^[a-z0-9][a-z0-9_-]{1,31}$", eid):
        raise HTTPException(422, "engine id: 2-32 chars, lowercase letters/digits/_-")
    if any(e["id"] == eid for e in db.llm_engines_list()):
        raise HTTPException(409, "an engine with this id already exists")
    if not body.host.strip():
        raise HTTPException(422, "host is required")
    cfg = {"id": eid, "label": body.label.strip() or eid,
           "subtitle": body.subtitle.strip(), "host": body.host.strip(),
           "ssh_host": body.ssh_host.strip(),
           "gpu": body.gpu if body.gpu in ("nvidia", "amd", "none") else "none",
           "ports": body.ports, "pve": body.pve}
    db.llm_engine_upsert(eid, cfg)
    llmmon.reload()
    return {"ok": True, "id": eid}


@app.delete("/api/llm/registry/{engine_id}")
def llm_registry_delete(request: Request, engine_id: str):
    _require_admin(request)
    if not any(e["id"] == engine_id for e in db.llm_engines_list()):
        raise HTTPException(404, "engine not found")
    db.llm_engine_delete(engine_id)
    llmmon.reload()
    return {"ok": True}


app.include_router(crossbench_router)
app.mount("/", StaticFiles(directory=str(BASE_DIR / "static"), html=True), name="static")
