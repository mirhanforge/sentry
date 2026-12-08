"""Live system monitoring: persistent SSH connections, 5s metric sampling,
hourly aggregates, SMART snapshots. Read-only commands, host-side."""
from __future__ import annotations

import asyncio
import json
import time

from .osscan import audit, ssh_audit

# One POSIX-sh sampler pass; prints KEY value lines. Uses a 1s window for
# CPU%/net rates; everything else is instant (/proc, /sys, df).
SAMPLER = r"""
S1=$(awk '/^cpu /{a=0;for(i=2;i<=NF;i++)a+=$i;print a,$5}' /proc/stat 2>/dev/null)
N1=$(awk 'NR>2{rx+=$2;tx+=$10}END{printf "%d %d",rx+0,tx+0}' /proc/net/dev 2>/dev/null)
sleep 1
S2=$(awk '/^cpu /{a=0;for(i=2;i<=NF;i++)a+=$i;print a,$5}' /proc/stat 2>/dev/null)
N2=$(awk 'NR>2{rx+=$2;tx+=$10}END{printf "%d %d",rx+0,tx+0}' /proc/net/dev 2>/dev/null)
echo "TS $(date +%s)"
[ -n "$S1" ] && [ -n "$S2" ] && echo "$S1 $S2" | awk \
 '{t1=$1;i1=$2;t2=$3;i2=$4; dt=t2-t1; di=i2-i1; if(dt>0)printf "CPU %.1f\n",100*(dt-di)/dt; else print "CPU 0"}'
[ -n "$N1" ] && [ -n "$N2" ] && echo "$N1 $N2" | awk \
 '{r=($3-$1)*8/1000; t=($4-$2)*8/1000; if(r<0)r=0; if(t<0)t=0; printf "NET %.1f %.1f\n",r,t}'
[ -r /proc/loadavg ] && echo "LOAD $(awk '{print $1,$2,$3}' /proc/loadavg)"
[ -r /proc/uptime ] && echo "UPTIME $(cut -d' ' -f1 /proc/uptime)"
[ -r /proc/meminfo ] && awk '/^MemTotal:/{mt=$2}/^MemAvailable:/{ma=$2}/^SwapTotal:/{st=$2}/^SwapFree:/{sf=$2}END{printf "MEM %d %d %.1f\nSWAP %d\n", mt, mt-ma, (mt>0?100*(mt-ma)/mt:0), st-sf}' /proc/meminfo
echo "DISK $(df -kP 2>/dev/null | awk 'NR>1 && $1!="tmpfs" && $5+0>m{m=$5}END{print m+0}')"
M=0; T=""
for f in /sys/class/hwmon/*/temp*_input; do [ -r "$f" ] || continue; v=$(cat "$f" 2>/dev/null)
  case "$v" in ''|*[!0-9]*) continue;; esac
  n=$(cat "$(dirname "$f")/name" 2>/dev/null); l=$(cat "${f%_input}_label" 2>/dev/null)
  T="${T}${T:+;}${l:-${n:-sensor}}|$v"; [ "$v" -gt "$M" ] 2>/dev/null && M=$v; done
for f in /sys/class/thermal/thermal_zone*/temp; do [ -r "$f" ] || continue; v=$(cat "$f" 2>/dev/null)
  case "$v" in ''|*[!0-9]*) continue;; esac
  z=$(cat "$(dirname "$f")/type" 2>/dev/null)
  T="${T}${T:+;}thermal:${z:-zone}|$v"; [ "$v" -gt "$M" ] 2>/dev/null && M=$v; done
[ "$M" -gt 0 ] && echo "TEMP $((M/1000))"
[ -n "$T" ] && echo "SENSORS $T"
true
"""

# Docker check: daemon state + every container (running and not). Runs on a
# slower cadence than the 5s metric sampler (~30s) — read-only commands only.
# DKSTATE: up | down | absent (no docker CLI) | noperm (CLI present, daemon
# not queryable by this user — not treated as a failure).
DOCKER_SAMPLER = r"""
if ! command -v docker >/dev/null 2>&1; then
  echo "DKSTATE absent"
else
  V=$(docker info --format '{{.ServerVersion}}' 2>/dev/null)
  if [ -n "$V" ]; then
    echo "DKSTATE up"
    echo "DKVER $V"
    docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}' 2>/dev/null | head -60 | sed 's/^/DKCT /'
  else
    E=$(docker info 2>&1)
    case "$E" in
      *ermission*|*denied*) echo "DKSTATE noperm" ;;
      *) echo "DKSTATE down" ;;
    esac
    ERRLINE=$(printf '%s' "$E" | grep -iE 'denied|error|cannot|refused|timeout|failed' | head -1 | cut -c1-160)
    if [ -z "$ERRLINE" ]; then ERRLINE=$(printf '%s' "$E" | tr '\n' ' ' | tail -c 160); fi
    printf '%s' "$ERRLINE" | sed 's/^/DKERR /'
  fi
fi
true
"""


def parse_docker(out: str) -> dict | None:
    """DOCKER_SAMPLER output -> {daemon, version, error, containers}; None if
    the sampler produced no DKSTATE line."""
    d: dict = {"daemon": "", "version": "", "error": "", "containers": []}
    for line in (out or "").splitlines():
        line = line.strip()
        if line.startswith("DKSTATE "):
            d["daemon"] = line[len("DKSTATE "):].strip()
        elif line.startswith("DKVER "):
            d["version"] = line[len("DKVER "):].strip()
        elif line.startswith("DKERR "):
            d["error"] = line[len("DKERR "):].strip()
        elif line.startswith("DKCT "):
            name, _, rest = line[len("DKCT "):].strip().partition("|")
            state, _, status = rest.partition("|")
            if name:
                d["containers"].append({"name": name, "state": state,
                                        "status": status})
    return d if d["daemon"] else None


def parse_sample(out: str) -> dict | None:
    """KEY-value sampler output -> metric dict (None if no usable line)."""
    m: dict = {}
    for line in (out or "").splitlines():
        key, _, rest = line.strip().partition(" ")
        try:
            if key == "TS":
                m["ts"] = float(rest)
            elif key == "CPU":
                m["cpu"] = float(rest)
            elif key == "NET":
                rx, tx = rest.split()[:2]
                m["net_rx_kbps"], m["net_tx_kbps"] = float(rx), float(tx)
            elif key == "LOAD":
                l1, l5, l15 = rest.split()[:3]
                m["load1"], m["load5"], m["load15"] = float(l1), float(l5), float(l15)
            elif key == "UPTIME":
                m["uptime_sec"] = float(rest)
            elif key == "MEM":
                total, used, pct = rest.split()[:3]
                m["mem_total_mb"], m["mem_used_mb"], m["mem_pct"] = \
                    int(total) // 1024, int(used) // 1024, float(pct)
            elif key == "SWAP":
                m["swap_used_mb"] = int(rest) // 1024
            elif key == "DISK":
                m["disk_pct"] = float(rest)
            elif key == "TEMP":
                c = float(rest)
                if -10 <= c <= 125:
                    m["temp_max"] = c
            elif key == "SENSORS":
                sensors = []
                for seg in rest.split(";"):
                    name, _, milli = seg.rpartition("|")
                    try:
                        c = round(int(milli) / 1000.0, 1)
                    except ValueError:
                        continue
                    if -10 <= c <= 125:
                        sensors.append({"name": name, "c": c})
                sensors.sort(key=lambda s: -s["c"])
                m["sensors"] = sensors[:8]
        except (ValueError, IndexError):
            continue
    if "ts" not in m and "cpu" not in m:
        return None
    m.setdefault("ts", time.time())
    return m


def _exec(client, cmd: str, timeout: int) -> str:
    _, out, _err = client.exec_command(cmd, timeout=timeout)
    return out.read().decode("utf-8", "replace")


class MonitorManager:
    RETENTION_SEC = 24 * 3600        # 5s-resolution data kept for 24h
    INTERVAL_SEC = 5
    SMART_EVERY_SEC = 6 * 3600       # SMART/hardware snapshot cadence

    def __init__(self, db, alerts=None):
        self.db = db
        self.alerts = alerts
        self.tasks: dict[str, asyncio.Task] = {}
        self.subs: dict[str, set[asyncio.Queue]] = {}

    # -- lifecycle -----------------------------------------------------------

    def start_all(self):
        for s in self.db.list_systems():
            if s["enabled"]:
                self.start(s["id"])

    def start(self, system_id: str):
        task = self.tasks.get(system_id)
        if task and not task.done():
            return
        self.tasks[system_id] = asyncio.create_task(self._run(system_id))

    def stop(self, system_id: str):
        task = self.tasks.pop(system_id, None)
        if task:
            task.cancel()

    def stop_all(self):
        for sid in list(self.tasks):
            self.stop(sid)

    # -- pub/sub for SSE -------------------------------------------------------

    def subscribe(self, system_id: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=240)
        self.subs.setdefault(system_id, set()).add(q)
        return q

    def unsubscribe(self, system_id: str, q: asyncio.Queue):
        self.subs.get(system_id, set()).discard(q)

    def _publish(self, system_id: str, m: dict):
        for q in self.subs.get(system_id, ()):
            try:
                q.put_nowait(m)
            except asyncio.QueueFull:
                pass  # slow consumer: drop sample rather than grow memory

    # -- main loop --------------------------------------------------------------

    async def _run(self, system_id: str):
        backoff = 10
        while True:
            client = None
            try:
                sysrow = self.db.get_system(system_id)
                if not sysrow:
                    return
                if not sysrow["enabled"]:
                    self.db.set_system(system_id, status="disabled")
                    if self.alerts:
                        await self.alerts.host_status(system_id, "disabled")
                    return
                cred = self.db.get_cred(sysrow["cred_id"])
                if not cred:
                    self.db.set_system(system_id, status="no-credential")
                    if self.alerts:
                        await self.alerts.host_status(system_id, "no-credential")
                    return
                runtime = {**cred, "host": sysrow["host"], "port": sysrow["port"] or 22}
                client = await asyncio.to_thread(ssh_audit.connect, runtime, 10)
                tr = client.get_transport()
                if tr:
                    tr.set_keepalive(30)
                self.db.set_system(system_id, status="monitoring", last_seen=time.time())
                if self.alerts:
                    await self.alerts.host_status(system_id, "monitoring")
                backoff = 10

                await self._hardware_snapshot(client, system_id)
                last_smart = time.time()
                last_uptime = None
                sample_n = 0

                while True:
                    out = await asyncio.to_thread(_exec, client, SAMPLER, 15)
                    m = parse_sample(out)
                    if m is not None:
                        up = m.get("uptime_sec")
                        if up is not None and self.alerts:
                            # uptime counter going backwards = reboot
                            if last_uptime is not None and up < last_uptime - 90:
                                await self.alerts.reboot(system_id, sysrow["name"], up)
                            last_uptime = up
                        self.db.insert_metric(system_id, m)
                        self.db.set_system(system_id, last_seen=m["ts"])
                        self._publish(system_id, m)
                        if self.alerts and sample_n % 6 == 0:
                            await self._docker_sample(client, system_id)
                        sample_n += 1
                        if time.time() - last_smart >= self.SMART_EVERY_SEC:
                            await self._hardware_snapshot(client, system_id)
                            last_smart = time.time()
                    else:
                        self.db.set_system(system_id, status="monitoring-busy")
                    self.db.rollup_and_purge(system_id, self.RETENTION_SEC)
                    await asyncio.sleep(self.INTERVAL_SEC)
            except asyncio.CancelledError:
                if client:
                    try:
                        client.close()
                    except Exception:
                        pass
                raise
            except Exception:
                if client:
                    try:
                        client.close()
                    except Exception:
                        pass
                self.db.set_system(system_id, status="unreachable")
                if self.alerts:
                    try:
                        await self.alerts.host_status(system_id, "unreachable")
                    except Exception:
                        pass
                try:
                    await asyncio.sleep(backoff)
                except asyncio.CancelledError:
                    raise
                backoff = min(backoff * 2, 300)

    async def _docker_sample(self, client, system_id: str):
        """Docker daemon + container snapshot: persist + evaluate transitions."""
        try:
            out = await asyncio.to_thread(_exec, client, DOCKER_SAMPLER, 25)
        except Exception:
            return
        dk = parse_docker(out)
        if dk is None or not self.alerts:
            return
        sysrow = self.db.get_system(system_id)
        name = sysrow["name"] if sysrow else system_id
        self.db.upsert_system_docker(system_id, time.time(), dk["daemon"],
                                     dk["version"], dk["containers"])
        await self.alerts.docker_sample(system_id, name, dk)

    async def _hardware_snapshot(self, client, system_id: str):
        """SMART + temps + CPU/RAM snapshot (on connect and every 6h)."""
        names = ["uname", "os_release", "lsblk", "smart", "temps", "cpu", "meminfo", "uptime"]
        outputs: dict[str, str] = {}
        for name in names:
            try:
                outputs[name] = await asyncio.to_thread(
                    _exec, client, ssh_audit.COMMANDS[name], 20)
            except Exception as exc:
                outputs[name] = f"__error__: {exc}"
        inv = audit.parse_unix(outputs)
        self.db.insert_smart(system_id, {
            "disks": inv.disks, "temps": inv.temps,
            "os_name": inv.os_name, "kernel": inv.kernel,
        })
        self.db.set_system(system_id,
                           os_name=inv.os_name or inv.caption,
                           hw={k: v for k, v in inv.hardware.items() if k != "raw"})
