// SQLite persistence (Node 22+ built-in node:sqlite — no native build step).
const { DatabaseSync } = require('node:sqlite');
const path = require('node:path');
const fs = require('node:fs');

const dataDir = process.env.CB_DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(dataDir, { recursive: true });

const db = new DatabaseSync(path.join(dataDir, 'crossbench.db'));

db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    username TEXT NOT NULL,
    auth TEXT NOT NULL DEFAULT 'key',          -- 'key' | 'password'
    key_path TEXT,                              -- path to private key on the CrossBench server
    key_pem TEXT,                               -- or paste the key directly
    password TEXT,
    sudo_password TEXT,                         -- for privilege escalation when the login user isn't root
    os_type TEXT DEFAULT 'unknown',             -- detected via uname
    caps TEXT,                                  -- JSON: detected tools (sysbench, fio, iperf3...)
    tags TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT
  );
  CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    bench_type TEXT NOT NULL,                   -- cpu | memory | disk | network | gpu
    status TEXT NOT NULL DEFAULT 'pending',     -- pending | running | ok | partial | error
    started_at TEXT,
    finished_at TEXT,
    duration_ms INTEGER,
    options TEXT,                               -- JSON run options (target, sizes...)
    error TEXT,
    log TEXT
  );
  CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL,
    name TEXT NOT NULL,                         -- e.g. cpu.sysbench_events_per_s
    value REAL NOT NULL,
    unit TEXT NOT NULL,
    probe TEXT NOT NULL,                        -- which probe produced it
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE INDEX IF NOT EXISTS idx_metrics_host_name ON metrics(host_id, name, created_at);
  CREATE INDEX IF NOT EXISTS idx_runs_host ON runs(host_id, started_at);
  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
  );
  CREATE TABLE IF NOT EXISTS update_status (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    checked_at TEXT,
    system_json TEXT,      -- {pm, count, packages:[{name,from,to}]}
    docker_json TEXT,      -- {present, containers:[{name,image,status,...}]}
    error TEXT
  );
  CREATE TABLE IF NOT EXISTS net_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    source TEXT,                    -- scan source label (local / host name)
    subnets TEXT,                   -- comma separated CIDRs scanned
    nodes INTEGER DEFAULT 0,        -- graph nodes
    guests INTEGER DEFAULT 0,       -- VMs + containers found
    status TEXT DEFAULT 'ok',       -- ok | error
    error TEXT,
    topology_json TEXT              -- full { nodes, links, segments, counts }
  );
  CREATE INDEX IF NOT EXISTS idx_netscans ON net_scans(created_at DESC);
`);

// migrations for older databases
const hostCols = db.prepare(`PRAGMA table_info(hosts)`).all().map((c) => c.name);
if (!hostCols.includes('sudo_password')) db.exec(`ALTER TABLE hosts ADD COLUMN sudo_password TEXT`);

const stmt = {
  hostInsert: db.prepare(`INSERT INTO hosts (name, hostname, port, username, auth, key_path, key_pem, password, sudo_password, tags)
                          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
  hostList: db.prepare(`SELECT id, name, hostname, port, username, auth, os_type, caps, tags, enabled, created_at, last_seen
                        FROM hosts ORDER BY name`),
  hostGet: db.prepare(`SELECT * FROM hosts WHERE id = ?`),
  hostUpdate: db.prepare(`UPDATE hosts SET name=?, hostname=?, port=?, username=?, auth=?, key_path=?, key_pem=?,
                          password=?, sudo_password=?, tags=?, enabled=? WHERE id=?`),
  hostDelete: db.prepare(`DELETE FROM hosts WHERE id = ?`),
  hostTouch: db.prepare(`UPDATE hosts SET last_seen=datetime('now') WHERE id = ?`),
  hostFacts: db.prepare(`UPDATE hosts SET os_type=?, caps=? WHERE id = ?`),

  runInsert: db.prepare(`INSERT INTO runs (host_id, bench_type, status, started_at, options) VALUES (?, ?, 'pending', NULL, ?)`),
  runStatus: db.prepare(`UPDATE runs SET status=?, started_at=?, finished_at=?, duration_ms=?, error=?, log=? WHERE id = ?`),
  runGet: db.prepare(`SELECT r.*, h.name AS host_name, h.hostname AS host_hostname FROM runs r JOIN hosts h ON h.id=r.host_id WHERE r.id = ?`),
  runList: db.prepare(`SELECT r.id, r.host_id, h.name AS host_name, r.bench_type, r.status, r.started_at, r.finished_at,
                       r.duration_ms, r.error FROM runs r JOIN hosts h ON h.id=r.host_id
                       ORDER BY r.id DESC LIMIT ?`),

  metricInsert: db.prepare(`INSERT INTO metrics (run_id, host_id, name, value, unit, probe) VALUES (?, ?, ?, ?, ?, ?)`),
  metricsForRun: db.prepare(`SELECT name, value, unit, probe FROM metrics WHERE run_id = ?`),
  metricNames: db.prepare(`SELECT DISTINCT name, unit FROM metrics ORDER BY name`),
  metricHistory: db.prepare(`SELECT m.created_at AS t, m.value, m.unit, h.name AS host_name, m.run_id
                             FROM metrics m JOIN hosts h ON h.id = m.host_id
                             WHERE m.name = ? AND (? = 0 OR m.host_id = ?)
                             ORDER BY m.id ASC LIMIT 1000`),

  settingGet: db.prepare(`SELECT value FROM settings WHERE key = ?`),
  settingSet: db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`),

  updateUpsert: db.prepare(`INSERT INTO update_status (host_id, checked_at, system_json, docker_json, error)
                            VALUES (?, ?, ?, ?, ?)
                            ON CONFLICT(host_id) DO UPDATE SET checked_at=excluded.checked_at,
                              system_json=excluded.system_json, docker_json=excluded.docker_json, error=excluded.error`),
  updateList: db.prepare(`SELECT u.*, h.name AS host_name FROM update_status u JOIN hosts h ON h.id=u.host_id`),

  netScanInsert: db.prepare(`INSERT INTO net_scans (source, subnets, nodes, guests, status, error, topology_json)
                             VALUES (?, ?, ?, ?, ?, ?, ?)`),
  netScanLatest: db.prepare(`SELECT * FROM net_scans ORDER BY id DESC LIMIT 1`),
  netScanGet: db.prepare(`SELECT * FROM net_scans WHERE id = ?`),
  netScanList: db.prepare(`SELECT id, created_at, source, subnets, nodes, guests, status, error
                           FROM net_scans ORDER BY id DESC LIMIT 20`),
};

function getSetting(key, fallback = null) {
  const row = stmt.settingGet.get(key);
  return row ? row.value : fallback;
}
function setSetting(key, value) {
  stmt.settingSet.run(key, String(value));
}

module.exports = { db, stmt, getSetting, setSetting };
