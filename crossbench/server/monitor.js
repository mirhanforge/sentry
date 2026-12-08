// Real-time monitoring: keeps one persistent SSH session per watched host and polls
// cheap kernel counters every 2s (works on Linux, Proxmox, BusyBox, FreeBSD).
const { stmt } = require('./db');
const ssh = require('./ssh');
const bus = require('./bus');

const INTERVAL_MS = 2000;

class Monitor {
  constructor() {
    this.sessions = new Map(); // hostId -> { conn, timer, prev, isBSD, stopped }
  }

  start(hostId) {
    if (this.sessions.has(hostId)) return;
    const host = stmt.hostGet.get(hostId);
    if (!host) throw new Error('host not found');
    const s = { conn: null, timer: null, prev: null, stopped: false };
    this.sessions.set(hostId, s);
    (async () => {
      try {
        s.conn = await ssh.connect(host);
        let uname = 'linux';
        try {
          const out = await ssh.exec(s.conn, `uname -s`, { timeoutMs: 10000 });
          uname = out.output.trim().toLowerCase();
        } catch { /* assume linux */ }
        s.isBSD = /freebsd|darwin|openbsd|netbsd/.test(uname);
        bus.broadcast({ type: 'monitor.started', hostId, hostName: host.name });
        s.timer = setInterval(() => this.tick(hostId, s), INTERVAL_MS);
        this.tick(hostId, s);
      } catch (e) {
        bus.broadcast({ type: 'monitor.error', hostId, error: e.message });
        this.stop(hostId);
      }
    })();
  }

  async tick(hostId, s) {
    if (s.stopped || !s.conn) return;
    try {
      const cmd = s.isBSD
        ? `sysctl -n vm.loadavg; sysctl -n kern.cp_times; sysctl -n hw.physmem vm.stats.vm.v_page_size vm.stats.vm.v_page_count vm.stats.vm.v_free_count`
        : `cat /proc/loadavg; head -1 /proc/stat; grep -E 'MemTotal:|MemAvailable:' /proc/meminfo; cat /proc/net/dev`;
      const { output } = await ssh.exec(s.conn, cmd, { timeoutMs: 5000 });
      const data = s.isBSD ? parseBSD(output) : parseLinux(output);
      if (!data) return;

      const now = Date.now();
      const sample = { type: 'monitor.data', hostId, ts: now };
      if (data.load1 != null) sample.load1 = data.load1;

      if (data.ticks && s.prev?.ticks) {
        const dt = data.ticks.total - s.prev.ticks.total;
        const di = data.ticks.idle - s.prev.ticks.idle;
        if (dt > 0) sample.cpu = Math.max(0, Math.min(100, (1 - di / dt) * 100));
      }
      if (data.memTotalMB != null) { sample.memTotalMB = data.memTotalMB; sample.memUsedMB = data.memUsedMB; }

      if (data.net && s.prev?.net && s.prev.ts) {
        const dtSec = (now - s.prev.ts) / 1000;
        if (dtSec > 0.5 && data.net.rx >= s.prev.net.rx) {
          sample.netRxMBs = (data.net.rx - s.prev.net.rx) / dtSec / 1e6;
          sample.netTxMBs = (data.net.tx - s.prev.net.tx) / dtSec / 1e6;
        }
      }

      s.prev = { ticks: data.ticks, net: data.net, ts: now };
      bus.broadcast(sample);
    } catch {
      // transient failure; retry next tick. Persistent failures surface via run errors.
    }
  }

  stop(hostId) {
    const s = this.sessions.get(hostId);
    if (!s) return;
    s.stopped = true;
    if (s.timer) clearInterval(s.timer);
    if (s.conn) try { s.conn.end(); } catch { /* ignore */ }
    this.sessions.delete(hostId);
    bus.broadcast({ type: 'monitor.stopped', hostId });
  }

  stopAll() { for (const id of [...this.sessions.keys()]) this.stop(id); }
}

function parseLinux(out) {
  const res = {};
  const load = out.match(/([\d.]+)\s+[\d.]+\s+[\d.]+\s/);
  if (load) res.load1 = parseFloat(load[1]);
  const stat = out.match(/cpu\s+([\d\s]+)/);
  if (stat) {
    const v = stat[1].trim().split(/\s+/).map(Number);
    res.ticks = { total: v.reduce((a, b) => a + b, 0), idle: v[3] + (v[4] || 0) };
  }
  const memT = out.match(/MemTotal:\s+(\d+)/);
  const memA = out.match(/MemAvailable:\s+(\d+)/);
  if (memT && memA) {
    res.memTotalMB = Math.round(parseInt(memT[1]) / 1024);
    res.memUsedMB = Math.round((parseInt(memT[1]) - parseInt(memA[1])) / 1024);
  }
  let rx = 0, tx = 0;
  for (const l of out.split('\n')) {
    if (/^\s*(eth|vmbr|en|bond|br-|br|wg|tun|lan|wan)/.test(l)) {
      const c = l.trim().split(/[\s:]+/).filter((x) => /^\d+$/.test(x)).map(Number);
      if (c.length >= 16) { rx += c[0]; tx += c[8]; }
    }
  }
  if (rx || tx) res.net = { rx, tx };
  return res;
}

function parseBSD(out) {
  const lines = out.trim().split('\n');
  const res = {};
  const load = (lines[0] || '').match(/[\d.]+/g);
  if (load) res.load1 = parseFloat(load[0]);
  const row = (lines[1] || '').trim().split(/\s+/).map(Number);
  if (row.length >= 5 && row.length % 5 === 0 && row.every(isFinite)) {
    // kern.cp_times: one flat array, 5 columns per cpu: user nice sys interrupt idle
    let idle = 0;
    for (let i = 4; i < row.length; i += 5) idle += row[i];
    res.ticks = { total: row.reduce((a, b) => a + b, 0), idle };
  }
  const vals = (lines[2] || '').trim().split(/\s+/).map(Number);
  if (vals.length >= 4 && vals.every(isFinite)) {
    const [phys, page, count, free] = vals;
    res.memTotalMB = Math.round(phys / 1048576);
    res.memUsedMB = Math.round(((count - free) * page) / 1048576);
  }
  return res;
}

module.exports = { monitor: new Monitor() };
