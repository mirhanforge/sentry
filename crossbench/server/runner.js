// Runs benchmarks over SSH, one queue per host, hosts run in parallel.
const { stmt, getSetting } = require('./db');
const ssh = require('./ssh');
const { buildProbes } = require('./benchmarks');
const provision = require('./provision');
const bus = require('./bus');

const capCache = new Map(); // hostId -> { os, caps } (invalidated on host test/update)

function invalidateCaps(hostId) { capCache.delete(hostId); }

class Runner {
  constructor() {
    this.queues = new Map(); // hostId -> array of runIds
    this.running = new Set(); // hostIds currently busy
    this.cancelled = new Set(); // runIds
  }

  enqueue(hostId, benchType, options) {
    const run = stmt.runInsert.run(hostId, benchType, options ? JSON.stringify(options) : null);
    const runId = Number(run.lastInsertRowid);
    const q = this.queues.get(hostId) || [];
    q.push(runId);
    this.queues.set(hostId, q);
    setImmediate(() => this.pump(hostId));
    return runId;
  }

  enqueueForHosts(hostIds, types, options) {
    const ids = [];
    for (const hid of hostIds) for (const t of types) ids.push(this.enqueue(hid, t, options));
    return ids;
  }

  pump(hostId) {
    if (this.running.has(hostId)) return;
    const q = this.queues.get(hostId) || [];
    const runId = q.shift();
    if (runId == null) return;
    this.running.add(hostId);
    this.execute(runId)
      .catch((e) => this.finish(runId, 'error', String(e.message || e)))
      .finally(() => {
        this.running.delete(hostId);
        setImmediate(() => this.pump(hostId));
      });
  }

  setStatus(runId, status, { startedAt, finishedAt, durationMs, error, log } = {}) {
    const run = stmt.runGet.get(runId);
    stmt.runStatus.run(
      status,
      startedAt ?? run.started_at,
      finishedAt ?? null,
      durationMs ?? run.duration_ms ?? null,
      error ?? run.error,
      log ?? null,
      runId
    );
    bus.broadcast({ type: 'run.status', runId, status, error: error ?? null });
  }

  // Install preferred benchmark tools on a host over a short-lived connection,
  // then refresh the capability cache. Failure is non-fatal (probes fall back).
  async ensureTools(hostRow, want, log) {
    let c;
    try {
      c = await ssh.connect(hostRow);
      const f = await ssh.detectCapabilities(c);
      const missing = want.filter((t) => !f.caps[t]);
      if (!missing.length) {
        capCache.set(hostRow.id, f);
        return f.caps;
      }
      const pf = await provision.detectFacts(ssh, c, hostRow);
      log(`auto-provision ${hostRow.name}: installing ${missing.join(', ')} via ${pf.pm || 'unknown package manager'}`);
      await provision.installTools(ssh, c, pf, missing, { onLog: log, caps: f.caps });
      const nf = await ssh.detectCapabilities(c);
      capCache.set(hostRow.id, nf);
      stmt.hostFacts.run(nf.os, JSON.stringify(nf.caps), hostRow.id);
      const still = missing.filter((t) => !nf.caps[t]);
      if (still.length) log(`auto-provision ${hostRow.name}: still missing ${still.join(', ')} — falling back to basic probes`);
      return nf.caps;
    } catch (e) {
      log(`auto-provision ${hostRow.name}: ${e.message}`);
      return null;
    } finally {
      if (c) try { c.end(); } catch { /* ignore */ }
    }
  }

  async execute(runId) {
    const run = stmt.runGet.get(runId);
    const host = stmt.hostGet.get(run.host_id);
    const t0 = Date.now();
    const logs = [];
    const log = (line) => {
      logs.push(line);
      if (logs.length > 4000) logs.shift();
      bus.broadcast({ type: 'run.log', runId, hostId: run.host_id, line });
    };
    this.setStatus(runId, 'running', { startedAt: new Date().toISOString().replace('T', ' ').slice(0, 19) });
    bus.broadcast({ type: 'run.start', runId, hostId: run.host_id, hostName: host.name, benchType: run.bench_type });

    if (!host || !host.enabled) {
      this.finish(runId, 'error', 'host missing or disabled', logs);
      return;
    }

    let conn;
    try {
      conn = await ssh.connect(host);
      stmt.hostTouch.run(host.id);

      const options = run.options ? JSON.parse(run.options) : {};
      const autoProvision = options.autoProvision ?? (getSetting('auto_provision') === '1');
      const want = provision.REQUIRED[run.bench_type] || [];
      if (autoProvision && want.length) await this.ensureTools(host, want, log);

      let facts = capCache.get(host.id);
      if (!facts) {
        facts = await ssh.detectCapabilities(conn);
        capCache.set(host.id, facts);
        stmt.hostFacts.run(facts.os, JSON.stringify(facts.caps), host.id);
      }
      const caps = facts.caps;

      const ctx = {
        diskSizeMB: options.diskSizeMB || 512,
        memSizeMB: options.memSizeMB || 128,
        settings: { speedtest_url: getSetting('speedtest_url') },
        networkTarget: null,
      };

      if (run.bench_type === 'network') {
        const targetId = options.targetHostId ||
          stmt.hostList.all().find((h) => h.id !== host.id && h.enabled)?.id;
        if (targetId) {
          const th = stmt.hostGet.get(targetId);
          if (th) {
            if (autoProvision) await this.ensureTools(th, provision.REQUIRED.network, log);
            const tfacts = capCache.get(th.id) || (await (async () => {
              try {
                const tc = await ssh.connect(th);
                const f = await ssh.detectCapabilities(tc);
                tc.end();
                capCache.set(th.id, f);
                stmt.hostFacts.run(f.os, JSON.stringify(f.caps), th.id);
                return f;
              } catch { return { caps: {} }; }
            })());
            ctx.networkTarget = { row: th, hostname: th.hostname, hasIperf3: !!tfacts.caps.iperf3 };
            log(`network target: ${th.name} (${th.hostname})`);
          }
        }
      }

      const probes = buildProbes(run.bench_type, caps, ctx);
      if (!probes.length) {
        this.finish(runId, 'error', `no probes available for '${run.bench_type}' on this device`, logs);
        return;
      }

      let okCount = 0, failCount = 0;
      for (const probe of probes) {
        if (this.cancelled.has(runId)) throw new Error('cancelled');
        try {
          const metrics = probe.special === 'iperf3'
            ? await this.runIperf3(conn, host, probe.target, log)
            : await this.runProbe(conn, probe, log);
          if (metrics && metrics.length) {
            okCount++;
            for (const m of metrics) {
              if (!isFinite(m.value)) continue;
              stmt.metricInsert.run(runId, host.id, m.name, m.value, m.unit, probe.name);
              bus.broadcast({ type: 'run.metric', runId, name: m.name, value: m.value, unit: m.unit });
              log(`  ✔ ${m.name} = ${m.value.toFixed(2)} ${m.unit}`);
            }
          } else {
            failCount++;
            log(`  ✖ ${probe.name || probe.special}: no parseable result`);
          }
        } catch (e) {
          failCount++;
          log(`  ✖ ${probe.name || probe.special}: ${e.message}`);
        }
      }

      if (ctx.meta) {
        for (const [k, v] of Object.entries(ctx.meta)) log(`  ℹ ${k}: ${v}`);
      }
      const status = okCount === 0 ? 'error' : failCount > 0 ? 'partial' : 'ok';
      this.finish(runId, status, okCount === 0 ? 'all probes failed' : null, logs, Date.now() - t0);
    } catch (e) {
      log(`  ✖ ${e.message}`);
      this.finish(runId, 'error', e.message, logs, Date.now() - t0);
    } finally {
      if (conn) try { conn.end(); } catch { /* ignore */ }
    }
  }

  async runProbe(conn, probe, log) {
    log(`▶ ${probe.name}`);
    const start = Date.now();
    const res = await ssh.exec(conn, probe.cmd, {
      onData: (l) => log(`   ${l}`),
      timeoutMs: probe.timeoutMs || 240000,
    });
    const elapsedMs = Date.now() - start;
    if (probe.timed) {
      const mbps = probe.timed.bytes / (elapsedMs / 1000) / 1e6;
      return [{ name: probe.timed.name, value: mbps, unit: 'MB/s' }];
    }
    if (res.code !== 0 && !res.output.trim()) return [];
    return probe.parse(res.output) || [];
  }

  // Bidirectional iperf3 between the source host and the network target.
  async runIperf3(sourceConn, sourceHost, target, log) {
    const metrics = [];
    let targetConn = null;
    const PORT = 5201;
    const runOnce = async (serverHostId, clientConn, serverConn, serverRow, clientRow) => {
      const dir = serverHostId === sourceHost.id ? `${clientRow.name} → ${serverRow.name}` : `${clientRow.name} → ${serverRow.name}`;
      log(`▶ iperf3 ${dir}`);
      // server side: single-shot daemon, clean up first
      await ssh.exec(serverConn, `iperf3 -k -s -p ${PORT} >/dev/null 2>&1 & SPID=$!; sleep 1; echo $SPID`, { timeoutMs: 15000 })
        .then((r) => { serverConn._iperfPid = (r.output.match(/\d+/) || [])[0]; });
      try {
        const out = await ssh.exec(clientConn, `iperf3 -c ${serverRow.hostname} -p ${PORT} -t 8 -J 2>/dev/null`, {
          onData: (l) => { if (!l.trim().startsWith('{') && !l.trim().startsWith('"')) log(`   ${l}`); },
          timeoutMs: 30000,
        });
        const start = out.output.indexOf('{');
        if (start < 0) throw new Error('no JSON output (firewall blocking port 5201?)');
        const j = JSON.parse(out.output.slice(start));
        const bps = j.end?.sum_received?.bits_per_second || j.end?.sum_sent?.bits_per_second;
        if (!bps) throw new Error('no bandwidth in result');
        return bps;
      } finally {
        try {
          if (serverConn._iperfPid) await ssh.exec(serverConn, `kill ${serverConn._iperfPid} 2>/dev/null; pkill -f 'iperf3 -k -s -p ${PORT}' 2>/dev/null; true`, { timeoutMs: 10000 });
        } catch { /* ignore */ }
      }
    };

    const sourceRow = { id: sourceHost.id, name: sourceHost.name, hostname: sourceHost.hostname };
    try {
      targetConn = await ssh.connect(target.row);
      // source -> target
      const fwd = await runOnce(target.row.id, sourceConn, targetConn, target.row, sourceRow);
      metrics.push({ name: 'net.iperf3_mbit_s', value: fwd / 1e6, unit: 'Mbit/s' });
      log(`  ✔ iperf3 forward = ${(fwd / 1e6).toFixed(1)} Mbit/s`);
    } catch (e) {
      log(`  ✖ iperf3 forward: ${e.message}`);
    }
    try {
      // target -> source
      const rev = await runOnce(sourceHost.id, targetConn, sourceConn, sourceRow, target.row);
      metrics.push({ name: 'net.iperf3_reverse_mbit_s', value: rev / 1e6, unit: 'Mbit/s' });
      log(`  ✔ iperf3 reverse = ${(rev / 1e6).toFixed(1)} Mbit/s`);
    } catch (e) {
      log(`  ✖ iperf3 reverse: ${e.message}`);
    } finally {
      if (targetConn) try { targetConn.end(); } catch { /* ignore */ }
    }
    return metrics;
  }

  finish(runId, status, error, logs, durationMs) {
    this.setStatus(runId, status, {
      finishedAt: new Date().toISOString().replace('T', ' ').slice(0, 19),
      durationMs,
      error,
      log: logs ? logs.join('\n') : undefined,
    });
  }
}

module.exports = { runner: new Runner(), invalidateCaps };
