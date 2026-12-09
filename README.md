# 🛡 Sentry — Self-Hosted Vulnerability Scanning & Fleet Monitoring

A self-hosted, Nessus-style remote vulnerability scanner with a web UI — a full
suite: scanner + live system monitoring + patch management + fleet CVE checks +
AI-inference observability + **CrossBench** hardware benchmarks (merged
sub-application, see below). Pure Python (stdlib networking + asyncio), FastAPI
backend, zero heavyweight dependencies — no Nmap, no Scapy, no root required.

![Sentry scan results — severity-rated findings with evidence and fix text](docs/scan-results.png)

> **Authorisation notice** — scanning networks you do not own or are not
> explicitly permitted to test is illegal in most jurisdictions. Use Sentry
> only on your own infrastructure, or with written authorisation. See the
> [Disclaimer](#disclaimer) and [License](#license) for the full terms —
> including that Sentry is **not for resale or corporate use**.

## Who this is for

You run a homelab or small self-hosted stack — a few Linux boxes, maybe a
Windows machine, possibly a local LLM/GPU node — and you want **one
lightweight tool** that answers: *what's vulnerable, what needs patching,
is anything degrading?* Sentry is agentless (SSH/WinRM — no daemons on
targets), pure Python (no Nmap, no Scapy, no root, no multi-container
stack), and it bundles fleet CVE checks, disk SMART wear trends, patch
management and local AI-inference/GPU observability in a single FastAPI
app.

It is **not** an enterprise Nessus/Tenable/Guardium replacement — it's a
personal-scale tool for infrastructure you own (see the authorization
notice above).

## Quick start

### Platform installers (easiest)

- **Linux:** `bash install-linux.sh` — finds or installs Python 3.12+, creates
  the venv, asks for your credential-encryption passphrase, port and bind
  address (loopback-only by default), and can register a systemd user service.
- **Windows:** double-click `install-windows.bat` — the same flow, including
  automatic Python installation when needed.

Step-by-step instructions for every platform, plus architecture and security
design notes: **SENTRY-INSTALL-DESIGN.docx** (in this folder).

### Docker

```bash
docker compose up -d          # UI on https://localhost:8377
```

Set the SENTRY_MASTER_KEY environment variable in your shell (or a `.env` file) so stored
SSH/WinRM credentials are encrypted with your own passphrase; without it
Sentry generates a key file inside the data volume. See `docker-compose.yml`.

### From source

```bash
cd sentry
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python sentry.py            # UI on https://127.0.0.1:8377
```

On first start Sentry generates a self-signed TLS certificate (browser will
warn once — accept it, or point `SENTRY_SSL_CERT`/`SENTRY_SSL_KEY` at real
certs) and bootstraps the admin account with **admin / admin**, forcing a
password change on first login — the server refuses every API call except the
password-change route until that happens.

Two things to know about the login posture: sessions are stateless signed
cookies, so changing a password does **not** revoke sessions already minted
with the old one (they expire on their own after 7 days — log out wherever
you want them gone); and there is no login lockout — PBKDF2 at 200k
iterations makes each guess expensive, but a determined attacker can keep
trying, so keep the instance on loopback (the default) or behind your own
reverse proxy.

Open the UI, click **New Scan**, enter targets (e.g. `scanme.nmap.org`) and
run. The API is documented at `/docs` (FastAPI OpenAPI).

CLI options: `--host` (default `127.0.0.1` — pass `0.0.0.0` to expose on the
local network), `--port`, `--reload`. The start scripts and installer read
`SENTRY_HOST` from `sentry.env` the same way (loopback by default; the
installer asks about it during setup).

## License at a glance

**SPEL-1.0** — free for **personal, educational, homelab and evaluation**
use. **No resale, no commercial or corporate use, no malicious use.**
Comes with **no warranty and no liability**. A plain-English summary sits
at the top of the [LICENSE](LICENSE); the numbered terms below it are the
binding text.

## Capabilities

- **Multi-target scans (Network Scan)** — hostnames, IPs and CIDRs (e.g.
  `192.168.1.0/24`), queued async scan jobs with live progress and cancel;
  **4 hosts in parallel** per scan (a full /24 with active probes takes ~90 s).
  Scans interrupted by a server restart are automatically marked
  `error (interrupted)`.
- **TCP connect port scanner** — profiles: Top 100 / ~1000 well-known /
  1–1024 / full 1–65535, or custom specs like `22,80,443,8000-8100`.
- **Service & version detection** — banner grabbing, HTTP `Server` headers,
  TLS handshakes, protocol fingerprinting.
- **Signature knowledge base** (`app/plugins/signatures.json`) — plugin-style
  signatures with CVSS scores, families, CVEs and remediation text:
  - version signatures (OpenSSH CVE-2024-6387, Apache 2.4.49/50 path traversal,
    nginx CVE-2017-7529, vsftpd 2.3.4 backdoor, IIS 6.0 CVE-2017-7269 …)
  - port-exposure signatures (telnet, AJP/Ghostcat, VNC, IPMI, SMB, RDP …)
  - **active configuration probes** — equivalent to Nessus non-credentialed
    checks: weak TLS protocols (SSLv3/TLS1.0/1.1), weak ciphers
    (NULL/EXPORT/3DES/RC4), certificate validity/self-signed/expiry,
    anonymous FTP, SMBv1 negotiation, SNMP `public` community, unauthenticated
    Redis / Docker API / Memcached / Elasticsearch / Kubernetes API,
    dangerous HTTP methods, directory listing, missing security headers.
- **Credentialed (authenticated) auditing** — SSH (Linux/macOS/BSD) and WinRM
  (Windows) logins added to any scan; stored credentials are **encrypted at
  rest** (Fernet AEAD, keyed by `SENTRY_MASTER_KEY` or a generated key file):
  - **patch weaknesses** — Windows hotfix KB analysis (MS17-010 EternalBlue,
    BlueKeep, general "not patched since June 2021" lag check, EOL Windows
    versions), Linux package-CVE signatures (sudo Baron Samedit/PwnKit,
    bash Shellshock, glibc, Dirty Pipe, Dirty COW) by installed version, and
    **live patch status**: the distro package manager (apt/dnf/yum/zypper/
    pacman/apk/opkg/pkg) is asked what is upgradable — updates from a
    `*-security` pocket raise the finding to High.
  - **configuration audits** — UAC off, Windows Firewall off, SMBv1 enabled,
    RDP enabled, built-in Administrator on, sshd `PermitRootLogin`/
    `PasswordAuthentication`/`PermitEmptyPasswords`, empty-password accounts,
    IP forwarding.
  - **inventory** — exact OS/kernel, local users (+ UID/shell/SID), installed
    packages (`dpkg`/`rpm`) and Windows applications (registry Uninstall),
    installed Windows updates, enabled services — browsable in the UI
    (Inventory panel) and included in JSON/HTML reports.
  - **hardware & disk health (SMART)** — physical disks with model/serial/size,
    SMART health, temperature, power-on hours, SSD wear, reallocated/pending
    sectors (`smartctl`, used with restricted sudo when available); CPU model,
    core count, RAM; temperatures from `/sys/class/hwmon` + thermal zones —
    all matched against hardware-health signatures (`SEN-7040…7046`):
    failing prefail attributes, degrading sectors, SSD endurance, hot disks,
    missing SMART capability, reboot-required, passwordless-sudo audit user.
  - All commands are **read-only**; credentials are stored in the local DB
    (file chmod 600) and never leave the scanner.
- **Live system monitoring (Monitoring → Systems)** — add a system once (host +
  SSH credential) and Sentry keeps one persistent SSH connection per system,
  sampling CPU %, load, RAM, disk usage, net rates, **uptime** and **all
  temperature sensors every 5 s**; charts stream live in the browser (SSE).
  24 h of 5-second data, hourly aggregates kept forever, SMART snapshots
  every 6 h (health trends). Fully read-only (`/proc`, `/sys`, `df`,
  `smartctl`).
- **Docker monitoring** — for every monitored system with the docker CLI,
  Sentry samples the daemon state and every container's state (~30 s cadence,
  `docker info` + `docker ps -a`, read-only): daemon up/down, docker version,
  per-container table on the system detail page. Hosts without docker report
  "not installed"; a user without docker group membership reports "no
  permission" (neither is treated as a failure).
- **Patch Management (Security → Patch Management)** — per monitored system:
  pending OS updates (package manager: apt/dnf/yum/zypper/pacman/apk),
  security-update count, reboot-required flag (`/run/reboot-required` or
  running-vs-installed kernel comparison), docker engine version + whether a
  docker package update is pending, and the image inventory with Docker Hub
  update checks (current / update available / local build / unknown).
  Auto re-checked every 6 h per system; "Check now" on demand. Owner-triggered
  actions (confirmed in the browser, logged with output tail): **Install
  updates** runs the distro upgrade over SSH (`sudo -n`, fails fast without
  passwordless sudo) and **Pull images** re-pulls images with available
  updates — containers are never restarted and reboots are never automatic.
  Job state (checking/installing/pulling/done/failed) persists in the DB and
  survives restarts as "interrupted".
- **Fleet CVE checks (Security group)** — the installed package inventory of
  every monitored Debian/Ubuntu system (deduplicated fleet-wide) is checked
  against OSV.dev (free, keyless): known vulnerabilities affecting the exact
  installed versions, with severity (distro word or stdlib CVSS v3 vector
  parser), fixed version, description and affected systems. Runs daily + on
  demand ("Check now"); findings first seen in a run are flagged NEW,
  severity / description / fix changes flag UPDATED, and the table is pruned
  to the current result set only when every system was inventoried. Pure
  read — nothing on the hosts is modified. Non-Debian/Ubuntu systems are
  skipped.
- **User access** — login + session auth for the whole suite: first start
  bootstraps an `admin` account with the default credentials **admin / admin**
  (`SENTRY_ADMIN_PASSWORD` env overrides) and **forces a password change on
  first use** (new password: min 8 characters). 👥 Users view: add users
  (admin), set/remove accounts (admin), change your own password. PBKDF2-SHA256
  password hashes, signed httponly session cookie (7d), all routes behind auth
  except `/login` + static assets + `/api/health`. The WebSocket relay
  (/crossbench/ws) checks the same session.
- **HTTPS by default** — Sentry serves TLS on its port. A self-signed cert
  (CN/SAN = this machine's hostname + localhost, 10 years, `SENTRY_TLS_CN`
  overrides) is generated into `data/ssl/` on first start; drop real certs in
  via `SENTRY_SSL_CERT` / `SENTRY_SSL_KEY`. Browsers show a one-time
  self-signed warning.
- **Failure alerts (Alerts page)** — transition-based notifications over
  Telegram:
  - host SSH link down / back up, **reboots** (uptime counter reset),
  - docker daemon down / back up,
  - container state changes (running → exited/restarting/dead/paused and back).
  First sighting of a component seeds silently (restarts never re-alert),
  recovery notices include the downtime, and a repeat reminder fires every
  `repeat_hours` (default 6) while a failure persists. Everything is logged in
  the Alerts page (30 d retention) with per-message delivery status.
  Config: `data/notify.json` (chmod 600) — `{"enabled": true,
  "repeat_hours": 6, "telegram": {"bot_token": "***", "chat_id": "…"}}`,
  editable via `PUT /api/alerts/config` or the Alerts page (token is write-only,
  never returned by the API). A startup digest reports anything already failing.
- **Risk scoring** — severity-weighted per-host and per-scan scores.
- **Reports** — JSON, CSV and standalone printable HTML export.
- **Dashboard** — fleet KPIs (systems offline, need patching, medium/high
  vulns, SMART issues — each linking to its detail view), severity charts,
  patch-status summary, scan history.
- **AI Inference observability (Monitoring → AI Inference)** — see the
  dedicated section below.
- **Hardware benchmarks (CrossBench)** — see the dedicated section below.

## Use cases

- **Homelab fleet oversight** — one pane of glass for your servers, SBCs,
  NAS boxes and workstations: liveness, temperature, disk health, pending
  patches, container state.
- **Small-office / single-admin IT** — you are the IT department; Sentry gives
  you Nessus-class visibility (ports, versions, config, patch level) without
  a commercial budget or agent deployments.
- **Security learning & home-lab practice** — scan `scanme.nmap.org`, your own
  lab VMs or deliberately-vulnerable targets (e.g. DVWA, Metasploitable) to
  learn what a scanner sees and why configurations matter.
- **Pre-/post-change verification** — confirm a new host exposes only the
  ports you intended, that TLS configs are not weak, that no anonymous
  services are reachable, after a build, migration or restore.
- **Patch cadence management** — know at a glance which machines are behind on
  security updates and which docker images have updates available, before you
  schedule maintenance.
- **AI/LLM homelab observability** — side-by-side live stats for your local
  inference engines (model, tokens/s, GPU/VRAM, queue), with benchmark
  trending over time.
- **Hardware health tracking** — SMART trends, temperatures and disk wear
  across the fleet, so a dying disk announces itself before it dies.

### Credentialed scans (SSH / WinRM)

1. **Credentials** page → add a credential:
   - **SSH** — username + password *or* private key; optional host pattern
     (fnmatch CSV, e.g. `192.168.1.*, 10.0.0.5`; empty = every scanned host).
     Use **Test** to verify against a host before scanning.
   - **WinRM (Windows)** — on the target run once (elevated):
     ```powershell
     winrm quickconfig
     winrm set winrm/config/service '@{AllowBasic="true"}'      # test labs only
     winrm set winrm/config/winrs '@{MaxMemoryPerShellMB="512"}'
     ```
     Basic auth sends passwords in plaintext — prefer the NTLM option on real
     networks, or restrict port 5985 to the scanner IP by firewall.
2. **New Scan** → tick credentials under *Authenticated audit*. After the port
   scan, matching hosts get an authenticated pass; findings appear like any
   other (plugin IDs `SEN-7xxx` patch/config, `SEN-8xxx` inventory) and the
   scan page gains an **Inventory** panel.
   Host patterns match the target name, its resolved IP, or its PTR record;
   name-based patterns are additionally DNS-resolved **once per scan**, so a
   CIDR scan (IP targets) still matches credentials scoped to hostnames even
   when the LAN has no PTR records. When a selected credential's pattern does
   **not** match a *live* host, the scan emits an explicit `SEN-9003` info
   finding saying so — a host with no OS/inventory data always shows *why*
   (pattern mismatch = SEN-9003, failed login = SEN-9002). Dead hosts are
   never audit-attempted.

Heuristic warning: package/kernel version matches on Linux can be wrong when
distributions backport fixes — evidence always names the observed version.

### Disk SMART on Linux targets (optional host prep)

`smartctl` needs root. For unprivileged audit users, install smartmontools on
the target and grant a **restricted** sudoers drop-in (one command only):

```bash
sudo apt-get install -y smartmontools
echo '%sudo ALL=(root) NOPASSWD: /usr/sbin/smartctl' | sudo tee /etc/sudoers.d/sentry-smartctl
sudo chmod 0440 /etc/sudoers.d/sentry-smartctl
```

Reversible with `sudo rm /etc/sudoers.d/sentry-smartctl && sudo apt-get purge smartmontools`.
Root credentials need nothing (smartctl runs directly). Where SMART is missing,
Sentry reports `SEN-7044` (info) with the fix, rather than guessing.

## How it resembles / differs from Nessus

| Area | Nessus | Sentry |
|---|---|---|
| Web UI, dashboards, reports | ✅ | ✅ |
| Plugin/signature KB with CVSS & CVE | huge commercial feed | ~72 open signatures, JSON-editable |
| Port scanning + service ID | SYN/many techniques | TCP connect + banner/TLS probing |
| Version-based CVE checks | ✅ | ✅ |
| Config audits (TLS, anon services) | ✅ | ✅ (subset) |
| Credentialed/patch scanning | ✅ | ✅ SSH + WinRM (Linux pkg CVEs, Windows KBs, config, users/software) |
| Hardware/asset inventory + SMART disk health | some plugins | ✅ (model/serial, health, wear, temps, power-on) |
| Live asset monitoring & metrics | ✅ (Agent/PR) | ✅ per-system SSH sampler, SSE charts, 24h + hourly history |
| Exploitation/verification | some plugins | ❌ by design — probes never send exploit payloads |

Version matches are **heuristic (banner-based)**; always verify findings
against installed package versions. Signatures are data — add your own to
`app/plugins/signatures.json` and they load on restart.

## Layout

```
sentry.py            launcher (uvicorn, TLS)
app/main.py          FastAPI app + REST API + auth middleware
app/auth.py          PBKDF2 users, signed session cookies
app/engine.py        scan orchestration / job manager
app/db.py            SQLite storage (data/sentry.db)
app/report.py        JSON / CSV / HTML export
app/plugins/signatures.json   the knowledge base
app/scanner/
  net.py             target expansion, port profiles, async connect scan
  services.py        banner grab, HTTP probe, TLS introspection
  probes.py          active config checks (non-intrusive)
  matcher.py         version + signature matching
  der.py             minimal X.509 DER parser (stdlib only)
app/osscan/
  ssh_audit.py       paramiko runner (read-only Linux/macOS commands)
  winrm_audit.py     pywinrm runner (single PowerShell inventory script)
  audit.py           inventory normalization + OS-signature evaluation
app/monitor.py       live monitor manager (SSH sampler, 5s ticks, SSE fan-out)
app/patchmon.py      patch-status poller (OS + Docker, owner-confirmed actions)
app/cvecheck.py      fleet CVE checks vs OSV.dev
app/llmmon.py        inference-engine poller (per-engine /health + /status,
                     tok/s probe, GPU/VRAM via SSH, VM CPU/RAM via PVE API)
app/crossbench_proxy.py  same-origin reverse proxy for CrossBench
app/static/          single-page dashboard (vanilla JS + vendored Chart.js)
tests/               unit tests: python -m unittest discover tests
```

## CrossBench (📊 Benchmark view) — merged sub-application

CrossBench (self-hosted hardware benchmark hub: CPU/RAM/Disk/Network/GPU over
agentless SSH, SQLite history, live WebSocket monitoring) is **part of this
project** — merged via `git subtree` into `crossbench/`, keeping its full
history. Design:

- CrossBench keeps its Node stack (`crossbench/server/index.js` + built Vite
  UI), bound to **127.0.0.1:4000 only** (`CB_HOST`/`CB_PORT` env).
- Sentry reverse-proxies it same-origin at **`/crossbench/*`** including the
  WebSocket `/crossbench/ws` (`app/crossbench_proxy.py`), so the whole suite is
  one application behind one port — no separate firewall entry, one UI (iframe
  view in the Sentry shell, lazy-loaded).
- The client build is patched for the prefix: vite `base=/crossbench/` and the
  WS URL points at `/crossbench/ws`. Rebuild after client changes:
  `cd crossbench && npm install && npm run build`.
- Data (SQLite + its SSH keypair) lives in `crossbench/server/data/`
  (gitignored). Run it as its own service (e.g. `node crossbench/server/index.js`
  under systemd/user tmux); Sentry proxies to it — both must be running for the
  Benchmark view to work.
- NOTE: user systemd units require **linger enabled** (`loginctl
  enable-linger <your-user>`), otherwise the user instance tears down after
  every SSH logout.

## AI Inference observability (Monitoring → AI Inference)

Side-by-side live stats for your local LLM inference engines: model in use,
busy/idle + queue, tok/s benchmark, token counts (real request traffic,
delta-integrated from `/status` — engines expose no cumulative counters), GPU
util + VRAM (rocm-smi/nvidia-smi over read-only SSH), disk, and VM CPU/RAM
from the Proxmox rrddata API (optional). A 64-token benchmark request runs
every ~60 s so idle engines still compare; "Bench now" triggers one on demand.
Retention: 24 h raw (10 s samples) + 30 d hourly rollups (`llm_metrics` /
`llm_hourly`).

Engines are added/removed in the UI (＋ Add engine) and stored in the DB
registry; nothing ships pre-configured. Engine ports are auto-discovered
(`/health` on :8080 then :8081; the `service` field distinguishes engine
types). Secrets — engine API keys, PVE token, SSH password — are read only
from environment variables (e.g. a systemd drop-in or `EnvironmentFile`),
never from the UI. Optional overrides: `SENTRY_LLM_ENGINES` (JSON file),
`SENTRY_PVE_URL`, `SENTRY_PVE_TOKEN`, `SENTRY_SSH_USER`, `SENTRY_SSH_PASSWORD`.
HTTPS probes (engine or PVE endpoints configured with `https://`) skip
certificate verification by default — the typical case is a self-signed cert
on a trusted LAN; point `SSL_CERT_FILE` at a CA bundle if you want them
verified.
Note: PVE 9.2 returns 501 for `/stats` and rejects `timeframe=minute` —
rrddata is queried with `timeframe=hour` (60 s samples).

<details>
<summary><strong>Configuration reference &amp; API</strong> (click to expand)</summary>

## Configuration reference

| Env var | Purpose |
|---|---|
| `SENTRY_ADMIN_PASSWORD` | bootstrap admin password (≥8 chars; skips the forced first-use change) |
| `SENTRY_SSL_CERT` / `SENTRY_SSL_KEY` | real TLS certs instead of the generated self-signed one |
| `SENTRY_TLS_CN` | CN/SAN hostname for the generated self-signed cert (default: machine hostname) |
| `SENTRY_LLM_ENGINES` | JSON file seeding the inference-engine registry |
| `SENTRY_PVE_URL` / `SENTRY_PVE_TOKEN` | Proxmox VE API (optional, for VM metrics on engine hosts) |
| `SENTRY_SSH_USER` | default SSH user for credentialed host actions (default `monitor`) |
| `SENTRY_SSH_PASSWORD` | SSH password for engine GPU/disk reads (llmmon) |
| `SENTRY_HOST` | bind address for the start scripts / installer (default `127.0.0.1`; `0.0.0.0` exposes on the local network) |
| `SSL_CERT_FILE` | CA bundle for verifying `https://` engine/PVE status probes (default: verification off for self-signed LAN endpoints) |
| `SENTRY_MASTER_KEY` | passphrase encrypting stored SSH/WinRM credentials at rest (unset → generated key file in `data/`) |
| `SENTRY_CROSSBENCH_ORIGIN` | CrossBench server origin for the `/crossbench/` proxy (default `http://127.0.0.1:4000`) |
| `CB_HOST` / `CB_PORT` | CrossBench bind (default `127.0.0.1:4000`; use `0.0.0.0` inside containers) |

Per-engine API-key env var *names* are configured with each engine entry
(`key_env` field); the values live only in your environment.

## API

```
POST   /api/scans                 start a scan (credential_ids optional)
GET    /api/scans                 list scans
GET    /api/scans/{id}            scan + hosts + findings
POST   /api/scans/{id}/cancel     cancel running scan
DELETE /api/scans/{id}            delete
GET    /api/scans/{id}/export?format=json|csv|html
GET    /api/scans/{id}/inventory  credentialed inventory (users/software/…)
POST   /api/credentials           add SSH/WinRM credential
GET    /api/credentials           list credentials (no secrets)
DELETE /api/credentials/{id}      delete
POST   /api/credentials/{id}/test?host=IP   connection/auth test
GET    /api/systems                monitored systems + last metric
POST   /api/systems                start monitoring {name, host, port, credential_id}
DELETE /api/systems/{id}           remove system (and its metric history)
POST   /api/systems/{id}/toggle    pause / resume monitoring
POST   /api/systems/{id}/reconnect force reconnect now
GET    /api/systems/{id}/metrics?hours=N   raw (≤24h) or hourly (>24h) points
GET    /api/systems/{id}/smart     latest SMART/hardware snapshot
GET    /api/systems/{id}/docker     latest docker daemon + container snapshot
GET    /api/systems/{id}/stream    SSE live metric stream (text/event-stream)
GET    /api/overview               dashboard KPIs (offline/needs-patch/vulns/SMART)
GET    /api/patches                per-system patch status (OS + Docker)
GET    /api/systems/{id}/patch     one system's patch status + job state
POST   /api/systems/{id}/patch/check   re-run the patch check now (background)
POST   /api/systems/{id}/patch/install owner-confirmed: distro upgrade via SSH
POST   /api/systems/{id}/patch/pull    owner-confirmed: pull updated images
GET    /api/cves                       CVE findings vs OSV.dev + job state
POST   /api/cves/check                 start a fleet CVE check now (background)
POST   /login / POST /logout           session auth (JSON {username, pw})
GET    /api/me                         current user + role + must_change
GET    /api/users                      list users (admin)
POST   /api/users                      add user (admin)
POST   /api/users/{u}/password         change password (self or admin)
DELETE /api/users/{u}                  delete user (admin)
GET    /api/llm/registry               inference engine registry (admin)
POST   /api/llm/registry               add engine (admin)
DELETE /api/llm/registry/{id}          remove engine (admin)
GET    /api/health                     unauthenticated liveness probe
GET    /api/alerts                 recent alerts (30d retention)
GET    /api/alerts/config          alert settings (token never exposed)
PUT    /api/alerts/config          update {enabled, repeat_hours, bot_token?, chat_id?}
POST   /api/alerts/test            send a Telegram test message now
GET    /api/llm/engines            inference engines: config + latest metrics
GET    /api/llm/metrics?hours=N    engine series (raw ≤24h, hourly >24h; &host=)
POST   /api/llm/probe/{host_id}    run a tok/s benchmark now
GET    /api/plugins               signatures
GET    /api/profiles              port profiles
GET    /api/stats                 dashboard aggregates
```

</details>

## Disclaimer

**Read this before using Sentry.**

1. **Authorised use only.** Sentry actively connects to, probes and queries
   remote systems. You are solely responsible for ensuring you own every
   target or hold explicit written authorisation to test it. Scanning systems
   without permission is illegal in most jurisdictions and may constitute a
   criminal offence. The authors assume **no responsibility whatsoever** for
   how Sentry is used.
2. **No malicious intent.** Sentry is a defensive observability tool: its
   probes are non-intrusive and **never send exploit payloads** (there is no
   exploitation, verification or attack-surface-growth capability by design).
   Using it to facilitate unauthorised access, harassment, or any harmful
   purpose is strictly prohibited by the license and contradicts the tool's
   purpose.
3. **No warranty.** The software is provided "as is", without warranty of any
   kind, express or implied, including but not limited to the warranties of
   merchantability, fitness for a particular purpose and non-infringement.
   Findings are heuristic (banner/version-based) and may contain false
   positives or false negatives; always verify against installed package
   versions before acting.
4. **No liability.** In no event shall the authors or copyright holders be
   liable for any claim, damages or other liability, whether in an action of
   contract, tort or otherwise, arising from, out of or in connection with the
   software or the use or other dealings in the software — including data
   loss, service disruption, security incidents, or damage to systems you
   monitor, scan or patch. The owner-confirmed actions (install updates, pull
   images) execute on **your** infrastructure at **your** risk.
5. **Not for resale or corporate use.** Sentry is released for personal,
   educational, homelab and evaluation use under the
   [SPEL-1.0 license](LICENSE). Selling it, offering it as a service, or
   deploying it inside a commercial/corporate environment is not permitted.

## License

Released under the **Sentry Personal / Evaluation License (SPEL) 1.0** — see
[LICENSE](LICENSE) for the full text. In short: personal / educational /
homelab / evaluation use only; no resale, no commercial or corporate use;
provided as-is with no warranty and no liability.
