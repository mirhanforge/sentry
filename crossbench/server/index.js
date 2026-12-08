// CrossBench server: REST API + WebSocket stream + static frontend.
const path = require('node:path');
const fs = require('node:fs');
const http = require('node:http');
const express = require('express');
const { WebSocketServer } = require('ws');

const { stmt, getSetting, setSetting } = require('./db');
const ssh = require('./ssh');
const { runner, invalidateCaps } = require('./runner');
const { monitor } = require('./monitor');
const provision = require('./provision');
const updates = require('./updates');
const network = require('./network');
const { serverKey } = require('./keys');
const bus = require('./bus');

const PORT = parseInt(process.env.CB_PORT || '4000', 10);
const HOST = process.env.CB_HOST || '127.0.0.1';

const app = express();
app.use(express.json({ limit: '2mb' }));

// ---------- hosts ----------
function publicHost(h) {
  const out = { ...h };
  delete out.password; delete out.key_pem; delete out.key_path; delete out.sudo_password;
  out.sudo_set = !!h.sudo_password;
  if (out.caps) { try { out.caps = JSON.parse(out.caps); } catch { out.caps = null; } }
  return out;
}

app.get('/api/hosts', (req, res) => {
  res.json(stmt.hostList.all().map(publicHost));
});

app.post('/api/hosts', (req, res) => {
  const b = req.body || {};
  if (!b.name || !b.hostname || !b.username) {
    return res.status(400).json({ error: 'name, hostname and username are required' });
  }
  const r = stmt.hostInsert.run(
    b.name.trim(), b.hostname.trim(), b.port || 22, b.username.trim(),
    b.auth === 'password' ? 'password' : 'key',
    b.key_path || null, b.key_pem || null,
    b.auth === 'password' ? (b.password || '') : null,
    b.sudo_password || null,
    b.tags || ''
  );
  res.status(201).json(publicHost(stmt.hostGet.get(Number(r.lastInsertRowid))));
});

app.put('/api/hosts/:id', (req, res) => {
  const id = parseInt(req.params.id, 10);
  const cur = stmt.hostGet.get(id);
  if (!cur) return res.status(404).json({ error: 'not found' });
  const b = { ...cur, ...req.body };
  stmt.hostUpdate.run(b.name, b.hostname, b.port, b.username, b.auth,
    b.key_path || null, b.key_pem || null, b.password || null, b.sudo_password || null, b.tags || '', b.enabled ? 1 : 0, id);
  invalidateCaps(id);
  res.json(publicHost(stmt.hostGet.get(id)));
});

app.delete('/api/hosts/:id', (req, res) => {
  monitor.stop(parseInt(req.params.id, 10));
  stmt.hostDelete.run(parseInt(req.params.id, 10));
  res.json({ ok: true });
});

app.post('/api/hosts/:id/test', async (req, res) => {
  const host = stmt.hostGet.get(parseInt(req.params.id, 10));
  if (!host) return res.status(404).json({ error: 'not found' });
  let conn;
  try {
    conn = await ssh.connect(host);
    const facts = await ssh.detectCapabilities(conn);
    stmt.hostFacts.run(facts.os, JSON.stringify(facts.caps), host.id);
    stmt.hostTouch.run(host.id);
    invalidateCaps(host.id);
    res.json({ ok: true, os: facts.os, caps: facts.caps });
  } catch (e) {
    res.status(502).json({ ok: false, error: e.message });
  } finally {
    if (conn) try { conn.end(); } catch { /* ignore */ }
  }
});

// Push CrossBench's own public key onto the target (uses a one-time password),
// then switch the host record to key auth and forget the password.
app.post('/api/hosts/:id/install-key', async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const host = stmt.hostGet.get(id);
  if (!host) return res.status(404).json({ error: 'not found' });
  const password = (req.body || {}).password ?? host.password;
  if (!password) return res.status(400).json({ error: 'password required to push the key' });
  let conn;
  try {
    conn = await ssh.connect(host, { auth: 'password', password });
    await provision.installKey(ssh, conn, { onLog: (l) => bus.broadcast({ type: 'prov.log', hostId: id, line: l }) });
    conn.end(); conn = null;
    stmt.hostUpdate.run(host.name, host.hostname, host.port, host.username, 'key', null, null, null, host.sudo_password || null, host.tags || '', 1, id);
    invalidateCaps(id);
    const c2 = await ssh.connect({ ...host, auth: 'key', key_pem: null, key_path: null, password: null });
    const facts = await ssh.detectCapabilities(c2);
    c2.end();
    stmt.hostFacts.run(facts.os, JSON.stringify(facts.caps), id);
    res.json({ ok: true, publicKey: serverKey().public, os: facts.os, caps: facts.caps });
  } catch (e) {
    res.status(502).json({ ok: false, error: e.message });
  } finally {
    if (conn) try { conn.end(); } catch { /* ignore */ }
  }
});

// Install benchmark tools on a target ('recommended' or an explicit list).
app.post('/api/hosts/:id/provision', async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const host = stmt.hostGet.get(id);
  if (!host) return res.status(404).json({ error: 'not found' });
  const log = (line) => bus.broadcast({ type: 'prov.log', hostId: id, line });
  let conn;
  try {
    conn = await ssh.connect(host);
    const capFacts = await ssh.detectCapabilities(conn);
    const tools = (req.body || {}).tools === 'recommended' || !(req.body || {}).tools
      ? provision.recommendedTools(capFacts.caps)
      : (req.body || {}).tools;
    const pf = await provision.detectFacts(ssh, conn, host);
    log(`detected: ${capFacts.os} · package manager: ${pf.pm || 'none'} · user: ${pf.isRoot ? 'root' : pf.sudoNonInteractive ? 'sudo (passwordless)' : pf.sudoPassword ? 'sudo (with stored password)' : 'unprivileged'}`);
    const result = await provision.installTools(ssh, conn, pf, tools, { onLog: log, caps: capFacts.caps });
    const nf = await ssh.detectCapabilities(conn);
    stmt.hostFacts.run(nf.os, JSON.stringify(nf.caps), id);
    invalidateCaps(id);
    log(result.failed.length ? `done with issues: installed ${result.installed.join(',') || 'nothing'}, failed: ${result.failed.join(', ')}` : `done: installed ${result.installed.join(', ') || 'nothing (all present)'}`);
    res.json({ ok: !result.failed.length, ...result, caps: nf.caps, facts: { os: nf.os, pm: pf.pm, isRoot: pf.isRoot } });
  } catch (e) {
    log(`✖ ${e.message}`);
    res.status(502).json({ ok: false, error: e.message });
  } finally {
    if (conn) try { conn.end(); } catch { /* ignore */ }
  }
});

app.get('/api/version', (req, res) => {
  const pkg = require('../package.json');
  res.json({ name: pkg.name, version: pkg.version, description: pkg.description });
});

app.get('/api/keys', (req, res) => {
  res.json({ publicKey: serverKey().public });
});

// ---------- runs ----------
app.post('/api/runs', (req, res) => {
  const b = req.body || {};
  const validTypes = ['cpu', 'memory', 'disk', 'network', 'gpu'];
  const types = (b.types || []).filter((t) => validTypes.includes(t));
  if (!types.length) return res.status(400).json({ error: `types required: ${validTypes.join(', ')}` });

  let hostIds;
  if (b.all || b.hostId === 'all') {
    hostIds = stmt.hostList.all().filter((h) => h.enabled).map((h) => h.id);
  } else {
    const hid = parseInt(b.hostId, 10);
    if (!stmt.hostGet.get(hid)) return res.status(404).json({ error: 'host not found' });
    hostIds = [hid];
  }
  if (!hostIds.length) return res.status(400).json({ error: 'no enabled hosts' });

  const options = {
    targetHostId: b.targetHostId ? parseInt(b.targetHostId, 10) : null,
    diskSizeMB: b.diskSizeMB ? parseInt(b.diskSizeMB, 10) : null,
    memSizeMB: b.memSizeMB ? parseInt(b.memSizeMB, 10) : null,
    autoProvision: typeof b.autoProvision === 'boolean' ? b.autoProvision : null,
  };
  res.status(202).json({ runIds: runner.enqueueForHosts(hostIds, types, options) });
});

app.get('/api/runs', (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || '50', 10), 500);
  const runs = stmt.runList.all(limit).map((r) => ({
    ...r,
    metrics: stmt.metricsForRun.all(r.id),
  }));
  res.json(runs);
});

app.get('/api/runs/:id', (req, res) => {
  const run = stmt.runGet.get(parseInt(req.params.id, 10));
  if (!run) return res.status(404).json({ error: 'not found' });
  run.metrics = stmt.metricsForRun.all(run.id);
  res.json(run);
});

// ---------- history ----------
app.get('/api/metric-names', (req, res) => {
  res.json(stmt.metricNames.all());
});

app.get('/api/history', (req, res) => {
  const name = req.query.name;
  if (!name) return res.status(400).json({ error: 'name query param required' });
  const hostId = parseInt(req.query.hostId || '0', 10) || 0;
  res.json(stmt.metricHistory.all(name, hostId, hostId));
});

// ---------- settings ----------
app.get('/api/settings', (req, res) => {
  res.json({
    speedtest_url: getSetting('speedtest_url', 'https://speed.cloudflare.com/__down?bytes=25000000'),
    auto_provision: getSetting('auto_provision', '1') === '1',
    update_check_interval_hours: parseFloat(getSetting('update_check_interval_hours', '12')),
    net_scan_subnets: getSetting('net_scan_subnets', ''),
    net_scan_source: getSetting('net_scan_source', 'auto'),
    net_scan_mode: getSetting('net_scan_mode', 'ports'),
  });
});
app.put('/api/settings', (req, res) => {
  if (req.body.speedtest_url) setSetting('speedtest_url', req.body.speedtest_url);
  if (typeof req.body.auto_provision === 'boolean') setSetting('auto_provision', req.body.auto_provision ? '1' : '0');
  if (req.body.update_check_interval_hours != null) {
    setSetting('update_check_interval_hours', Math.max(0, parseFloat(req.body.update_check_interval_hours) || 0));
    updates.reschedule();
  }
  if (req.body.net_scan_subnets != null) setSetting('net_scan_subnets', String(req.body.net_scan_subnets));
  if (req.body.net_scan_source != null) setSetting('net_scan_source', String(req.body.net_scan_source));
  if (req.body.net_scan_mode != null) setSetting('net_scan_mode', ['ports', 'ping', 'arp'].includes(req.body.net_scan_mode) ? req.body.net_scan_mode : 'ports');
  res.json({ ok: true });
});

// ---------- network map ----------
app.get('/api/network/topology', (req, res) => {
  res.json({ topology: network.latestTopology(), history: network.scanHistory() });
});

app.get('/api/network/local-facts', async (req, res) => {
  try { res.json(await network.localFacts()); } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/network/scan', (req, res) => {
  const b = req.body || {};
  network.scan({ subnets: b.subnets, source: b.source, mode: b.mode }).catch(() => {}); // streams over WS
  res.status(202).json({ ok: true });
});

// ---------- updates ----------
app.get('/api/updates/status', (req, res) => {
  res.json({ statuses: updates.getStatus(), pending: updates.totalPending() });
});

app.post('/api/updates/check', (req, res) => {
  const b = req.body || {};
  if (b.all) { updates.checkAll(); return res.status(202).json({ ok: true, all: true }); }
  const host = stmt.hostGet.get(parseInt(b.hostId, 10));
  if (!host) return res.status(404).json({ error: 'host not found' });
  updates.checkHost(host).catch(() => {});
  res.status(202).json({ ok: true, hostId: host.id });
});

app.post('/api/updates/apply', async (req, res) => {
  const b = req.body || {};
  const host = stmt.hostGet.get(parseInt(b.hostId, 10));
  if (!host) return res.status(404).json({ error: 'host not found' });
  const job = b.job || {};
  if (!['system', 'docker'].includes(job.kind)) return res.status(400).json({ error: "job.kind must be 'system' or 'docker'" });
  if (job.kind === 'docker' && !job.container?.name) return res.status(400).json({ error: 'job.container.name required' });
  try {
    updates.apply(host, job).catch(() => {}); // stream result via WebSocket
    res.status(202).json({ ok: true });
  } catch (e) {
    res.status(409).json({ error: e.message });
  }
});

// ---------- static frontend (production build) ----------
const dist = path.join(__dirname, '..', 'client', 'dist');
if (fs.existsSync(dist)) {
  app.use(express.static(dist));
  app.get(/^\/(?!api|ws).*/, (req, res) => res.sendFile(path.join(dist, 'index.html')));
}

// ---------- WebSocket ----------
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });
wss.on('connection', (ws) => {
  bus.attach(ws);
  ws.send(JSON.stringify({ type: 'hello', hostsOnline: [] }));
  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return; }
    try {
      if (msg.type === 'monitor:start') monitor.start(parseInt(msg.hostId, 10));
      if (msg.type === 'monitor:stop') monitor.stop(parseInt(msg.hostId, 10));
    } catch (e) {
      ws.send(JSON.stringify({ type: 'error', error: e.message }));
    }
  });
});

server.listen(PORT, HOST, () => {
  console.log(`CrossBench server on http://${HOST}:${PORT}  (WS: /ws)`);
  console.log(`DB: ${process.env.CB_DATA_DIR || path.join(__dirname, 'data')}/crossbench.db`);
  updates.reschedule();
  setTimeout(() => updates.checkAll().catch(() => {}), 15000); // first sweep shortly after boot
});

process.on('SIGINT', () => { monitor.stopAll(); process.exit(0); });
process.on('SIGTERM', () => { monitor.stopAll(); process.exit(0); });
