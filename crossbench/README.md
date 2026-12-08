# ◈ CrossBench

**v1.1.0** — self-hosted benchmark hub for your homelab. Add Proxmox nodes, Linux boxes,
firewalls and switches by hostname/IP, then run **CPU / RAM / Disk / Network /
GPU** benchmarks against one system or **all of them at once** — from one page.
Every result is stored forever in SQLite, and you get **live monitoring**
(CPU, RAM, load, network traffic) streamed over WebSockets.

```
┌──────────────┐  SSH (agentless)   ┌────────────────────────────────┐
│  CrossBench  │ ─────────────────────────▶ pve1 (Proxmox, Linux)    │
│  web + server│                    ├────────────────────────────────┤
│  :4000       │ ─────────────────────────▶ nas01 (Linux)            │
│  SQLite      │                    ├────────────────────────────────┤
│  history     │ ─────────────────────────▶ router (pfSense/FreeBSD) │
└──────────────┘                    └────────────────────────────────┘
```

## Quick start

### Option A — Docker (recommended)
```bash
cd crossbench
docker compose up -d --build     # UI + API on http://<this-machine>:4000
```
Data (SQLite DB + CrossBench's SSH keypair) persists in `./data`.

### Option B — native, one script
```bash
cd crossbench
./setup.sh                       # checks Node >= 22.5, installs deps, builds the UI
./start.sh                       # http://<this-machine>:4000
```
Optional: run headless on boot with `sudo ./install-service.sh` (systemd).

### Option C — development (hot reload)
```bash
npm run dev                      # API :4000 + Vite UI :5173 (proxied)
```

Open the UI, go to **Systems**, add your boxes (add as `root` on
Proxmox/Linux so CrossBench can install tools for you), then press
**🔧 Tools** on each one — CrossBench SSHes in, detects the package manager
and installs `sysbench`, `fio`, `iperf3`, `curl`, `wget` (and builds
gpu-burn on NVIDIA boxes) if missing. Nothing else needs to be installed by
hand, anywhere. Then hit **Run**, pick one system (or *All systems*) from
the dropdown, pick benchmark types, and launch — **Auto-install missing
tools** stays on by default, so any tool added later is installed on demand.

### Access from the browser
- Add a host with **password auth + "Install CrossBench's SSH key"** and
  CrossBench connects once with the password, installs its own keypair
  (generated on first boot under `server/data/`), then **forgets the
  password**. Or paste an existing key / use a key path on this machine.
- Your public key is always shown under *Add a system → CrossBench public
  key* if you prefer authorizing manually (`ssh-copy-id` style).

### Requirements
- Node.js **22.5+** on the CrossBench server (uses built-in `node:sqlite`).
- Target systems need only **SSH**. No agents, ever.
- Targets should use a POSIX shell (`sh`/`bash`). On pfSense/OPNsense set the
  admin shell accordingly, or benchmarks still work if their shell accepts
  `for … do … done` (csh variants may need `chpass -s /bin/sh root`).

## Auto-provisioning supported package managers
`apt` (Debian/Ubuntu/**Proxmox**), `dnf`/`yum` (Fedora/RHEL), `zypper`
(openSUSE), `pacman` (Arch), `apk` (Alpine), `opkg` (OpenWrt), `pkg`
(FreeBSD/pfSense/OPNsense). Install runs as root, or via passwordless
`sudo -n` when the SSH user isn't root; otherwise CrossBench says so plainly
and falls back to the basic probes.

## What each benchmark runs (and how it degrades)

Probes are tried in order of accuracy; **every probe that works is recorded**,
tagged with its source, so your history stays comparable per tool:

| Type | Preferred probe | Fallbacks (BusyBox / minimal devices) |
|---|---|---|
| CPU | `sysbench cpu` (events/s) | `openssl speed sha256` (MB/s), `dd \| sha256sum` pipe (MB/s) |
| RAM | `sysbench memory` (MB/s) | write/read to `/dev/shm` via `dd` (size configurable) |
| Disk | `fio` mixed rw (MB/s + latency) | `dd` with `conv=fdatasync` (falls back to plain dd) |
| Network | `ping` (latency/loss) + **bidirectional `iperf3`** between two selected systems | HTTP download speed via `curl` (Cloudflare, URL configurable) |
| GPU | `gpu-burn` (TFLOPS) | `nvidia-smi` info: name/driver/VRAM/temp/util/power |

Notes:
- **iperf3** runs a one-shot server on the target (port 5201) and measures both
  directions; make sure the target's firewall allows it, or just rely on the
  ping/HTTP probes.
- Disk read is cache-boosted unless the SSH user can write
  `/proc/sys/vm/drop_caches` (i.e. root). Values stay useful as per-host trends.
- Switches without a POSIX shell: add them anyway — the *Test* button will tell
  you what's possible; for SNMP-only devices see roadmap below.

## Real-time monitoring

The Run tab can watch any system live (2s refresh): CPU %, used/total RAM,
load average, network RX/TX, plus a CPU sparkline. On Linux/Proxmox/BusyBox it
reads `/proc`; on FreeBSD (pfSense/OPNsense) it uses `sysctl` — one persistent
SSH connection per watched host, no agent, no cron.

## History & data model

SQLite at `server/data/crossbench.db` (WAL mode):
- `hosts` — connection info + detected OS/capabilities
- `runs` — one per benchmark execution (status: ok / partial / error, full log)
- `metrics` — every parsed number, forever: `cpu.sysbench_events_per_s`,
  `disk.dd_write_mb_s`, `net.iperf3_mbit_s`, …

The History tab charts any metric over time, one line per system, plus a full
runs table. Because values carry their probe name, tool upgrades never
silently poison your trends.

## Updates dashboard

The **Updates** tab checks every system on demand or on a schedule (off / 1h /
6h / 12h / 24h — configurable) and shows a red pending-count badge in the nav:

- **System package updates** — apt / dnf / yum / zypper / pacman / apk / opkg /
  pkg, with the full package list (`name  old → new`).
- **Docker image updates** — every container is compared against the registry
  digest (works for Jellyfin and anything else on Docker Hub, ghcr, quay…).
  `✓ latest`, `update <local→latest>` or `?` (private registry / `:latest` tag).
- **Apply from the app** — "Update OS" runs the package upgrade (optionally
  reboots); containers update one-by-one: compose-managed containers go through
  `docker compose pull && up -d`; plain containers are pulled, their full
  inspect config is **backed up on the target** (`/tmp/crossbench_backup_<name>.json`)
  and they are recreated with the same ports/volumes/env/restart policy. If
  recreate fails, the backup path is printed in the log.
- All output streams live in the Update log console.

## Network map (Nmap + Proxmox)

The **Map** tab draws your whole lab as a graph: subnets, the router, switches,
NAS/printer/camera, Proxmox nodes, their bridges — and every VM/CT hanging off
the hypervisor and bridge it belongs to.

Two data sources are merged:

- **Discovery** — Nmap (`-sS`/`-sT`, host discovery + top-100 ports) run on any
  system you pick as the scan source; CrossBench installs nmap there
  automatically when that system has root or a sudo password. If nmap isn't
  available anywhere, it falls back to a ping sweep + ARP table + TCP connect
  probes, so the screen still works on a stock machine.
- **Proxmox** — every CrossBench system that answers `pvesh` contributes its
  cluster inventory: nodes (IPs from `corosync.conf`, so no DNS needed),
  VMs/CTs with their `net0` MAC + bridge, and node network interfaces
  (bridges, VLANs, gateways). VLAN interfaces found on Proxmox are added to the
  scan list automatically.

MAC addresses tie the two together: a scanned host whose ARP MAC matches a
VM's `net0` MAC becomes that VM — with its name, node, ports and status in one
node. Click any node for details, or **Add as system** to bring it under
CrossBench management (a green dot marks systems you already monitor).

Extra subnets/VLANs go in the *Subnets* box (comma separated, e.g.
`192.168.1.0/24, 10.10.20.0/24`). Scan depth is either *hosts + ports* or
*hosts only*. Each scan is stored, so the map can be re-opened any time.

For the fullest picture: give the scan source root (a PVE node — full ARP/ICMP
sweep, nmap auto-install), enable the QEMU guest agent on VMs (PVE then reports
their IPs), and add per-VLAN subnets if your switch tags them.

## Non-root users & sudo

Hosts that don't allow root login work via **sudo**:

- Give the host a **Sudo password** (Systems tab → *Sudo* button, or the field
  in the add form). Every privileged operation — tool installs, OS updates,
  docker commands — then runs through `sudo -S` with the password delivered
  over the SSH channel's **stdin: it never appears in the command line or the
  target's process list**. If the target's sudo requires a tty, CrossBench
  retries with a pty and types the password at the prompt automatically.
- Even better, skip storing a password: add `user ALL=(ALL) NOPASSWD: ALL`
  for your CrossBench user on the target — it is detected and preferred.
- The sudo password lives in the local SQLite DB like other credentials —
  never returned by any API, shown only as a `sudo pw ✓` marker.

## Configuration

Env vars for the server: `CB_PORT` (4000), `CB_HOST` (0.0.0.0),
`CB_DATA_DIR` (`server/data`).
Settings UI/API: `speedtest_url` for the HTTP download probe.

## Security notes (please read)

- Credentials are stored in the local SQLite file — but pushing the
  CrossBench key **removes the password from the DB** afterwards, and the
  recommended flow is key-only. Prefer SSH keys; keep the CrossBench host
  disk-encrypted.
- It listens on `0.0.0.0` by default with **no authentication** — keep it on
  your LAN/VLAN, or put it behind a reverse proxy with auth / Tailscale.
- Benchmark commands are fixed, built-in, and read-only except temp files
  (`/dev/shm/.crossbench`, `/var/tmp/.crossbench_*`) which are removed after.

## Recommendations for your lab

1. **Add systems as root@** (Proxmox/Linux) — CrossBench then installs every
   benchmark tool itself via **🔧 Tools**; nothing to do by hand.
2. Allow **port 5201** between two systems if you want bidirectional iperf3
   (the router/firewall UI shows nothing special — just a firewall rule).
3. **Network between two nodes**: pick target system in the dropdown to get
   iperf3 both directions — great for validating link/aggregation changes.
4. Weekly trend: after a few weeks of manual runs the History charts show
   thermal throttling / degrading disks. (Scheduled runs — see roadmap.)
5. For GPU boxes, install [gpu-burn](https://github.com/wilicc/gpu-burn) for
   real TFLOPS numbers.

## Roadmap ideas (easy next steps)
- Scheduled / on-boot benchmark runs (cron in the runner queue)
- SNMP collector for switches without shell access (latency, interface stats)
- Alert thresholds per metric (e.g. disk write dropped 30% → notify)
- CPU temperature via `sensors`/`coretemp` into the live monitor
- Export endpoint so Grafana can read the same SQLite DB

## Layout

```
crossbench/
├── server/          Node API + SSH runner + monitor (express, ssh2, ws, node:sqlite)
│   ├── index.js     routes, WebSocket, static serving of built UI
│   ├── db.js        schema + queries
│   ├── ssh.js       connect / exec / capability detection
│   ├── keys.js      CrossBench's own SSH keypair (data/crossbench_ed25519)
│   ├── provision.js package-manager detection + tool installation + key push
│   │                + privilege wrapper (root / sudo -n / sudo -S password)
│   ├── updates.js   OS package + Docker image update checks and remote apply
│   ├── network.js   Nmap/ARP discovery + Proxmox (pvesh) inventory → topology graph
│   ├── benchmarks.js  probe catalog + result parsers
│   ├── runner.js    per-host queues, auto-provision, iperf3, log streaming
│   └── monitor.js   live CPU/RAM/net sampler (Linux + FreeBSD)
├── client/          React + Vite + Recharts
│   └── src/         App, RunTab (launch + live console + monitor),
│                    HistoryTab (trends), UpdatesTab (update dashboard),
│                    MapTab (network diagram), HostsTab (systems + sudo password)
├── setup.sh  start.sh  install-service.sh   native deploy (deps+build / run / systemd)
├── Dockerfile  docker-compose.yml           container deploy
└── server/data/     SQLite DB + CrossBench keypair + log (or /data in Docker)
```
