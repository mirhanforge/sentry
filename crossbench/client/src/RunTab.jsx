import React, { useEffect, useMemo, useRef, useState } from 'react';
import { api } from './api.js';

const TYPES = [
  { id: 'cpu', label: 'CPU' },
  { id: 'memory', label: 'RAM' },
  { id: 'disk', label: 'Disk' },
  { id: 'network', label: 'Network' },
  { id: 'gpu', label: 'GPU' },
];

export default function RunTab({ hosts, ws, wsEvents, monitorBuf }) {
  const [hostId, setHostId] = useState('all');
  const [types, setTypes] = useState(['cpu', 'memory', 'disk', 'network']);
  const [targetHostId, setTargetHostId] = useState('');
  const [diskSizeMB, setDiskSizeMB] = useState(512);
  const [memSizeMB, setMemSizeMB] = useState(128);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [runs, setRuns] = useState(new Map()); // runId -> {hostId, hostName, type, status, lines[]}
  const [focusRun, setFocusRun] = useState(null);
  const [monitorHost, setMonitorHost] = useState('');
  const [autoProvision, setAutoProvision] = useState(true);
  const consoleRef = useRef(null);

  useEffect(() => { api.settings().then((s) => setAutoProvision(!!s.auto_provision)).catch(() => {}); }, []);

  // Apply run-related WS events incrementally
  const seen = useRef(0);
  useEffect(() => {
    setRuns((prev) => {
      const next = new Map(prev);
      for (let i = seen.current; i < wsEvents.length; i++) {
        const ev = wsEvents[i];
        if (ev.type === 'run.start') {
          next.set(ev.runId, { hostId: ev.hostId, hostName: ev.hostName, type: ev.benchType, status: 'running', metrics: [], lines: [] });
        } else if (ev.type === 'run.log') {
          const r = next.get(ev.runId);
          if (r) r.lines = [...r.lines.slice(-800), ev.line];
        } else if (ev.type === 'run.status') {
          const r = next.get(ev.runId);
          if (r) r.status = ev.status, r.error = ev.error;
        } else if (ev.type === 'run.metric') {
          const r = next.get(ev.runId);
          if (r) r.metrics = [...r.metrics, ev];
        }
      }
      seen.current = wsEvents.length;
      return next;
    });
  }, [wsEvents]);

  const focused = focusRun != null ? runs.get(focusRun) : null;
  useEffect(() => {
    const el = consoleRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [focused?.lines.length]);

  const toggleType = (t) =>
    setTypes((prev) => (prev.includes(t) ? prev.filter((x) => x !== t) : [...prev, t]));

  const startRun = async () => {
    setErr(''); setBusy(true);
    try {
      const res = await api.run({
        hostId, all: hostId === 'all',
        types,
        targetHostId: targetHostId || null,
        diskSizeMB: diskSizeMB || null,
        memSizeMB: memSizeMB || null,
        autoProvision,
      });
      setFocusRun(res.runIds[0] ?? null);
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const startMonitor = () => { if (monitorHost && ws.current) ws.current.send({ type: 'monitor:start', hostId: parseInt(monitorHost, 10) }); };
  const stopMonitor = () => { if (monitorHost && ws.current) ws.current.send({ type: 'monitor:stop', hostId: parseInt(monitorHost, 10) }); };
  const monSamples = monitorHost ? monitorBuf.current.get(parseInt(monitorHost, 10)) || [] : [];
  const mon = monSamples[monSamples.length - 1];

  const runList = [...runs.entries()].sort((a, b) => b[0] - a[0]);
  const activeCount = runList.filter(([, r]) => r.status === 'running' || r.status === 'pending').length;

  return (
    <div className="grid-2col">
      <section className="card">
        <h2>Launch benchmarks</h2>
        <div className="form-row">
          <label>System</label>
          <select value={hostId} onChange={(e) => setHostId(e.target.value)}>
            <option value="all">— All systems —</option>
            {hosts.filter((h) => h.enabled).map((h) => (
              <option key={h.id} value={h.id}>{h.name} ({h.hostname})</option>
            ))}
          </select>
        </div>
        <div className="form-row">
          <label>Benchmarks</label>
          <div className="chips">
            {TYPES.map((t) => (
              <button key={t.id}
                className={`chip ${types.includes(t.id) ? 'on' : ''}`}
                onClick={() => toggleType(t.id)}>{t.label}</button>
            ))}
          </div>
        </div>
        {types.includes('network') && (
          <div className="form-row">
            <label>Network target</label>
            <select value={targetHostId} onChange={(e) => setTargetHostId(e.target.value)}>
              <option value="">auto (another system)</option>
              {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
            </select>
          </div>
        )}
        <label className="toggle-row">
          <input type="checkbox" checked={autoProvision}
            onChange={(e) => { setAutoProvision(e.target.checked); api.saveSettings({ auto_provision: e.target.checked }).catch(() => {}); }} />
          {' '}Auto-install missing benchmark tools on targets (sysbench / fio / iperf3) before running
        </label>
        <details className="adv">
          <summary>Advanced sizes</summary>
          <div className="form-row">
            <label>Disk test size (MB)</label>
            <input type="number" value={diskSizeMB} min="64" max="4096" step="64"
              onChange={(e) => setDiskSizeMB(parseInt(e.target.value, 10) || 512)} />
            <label>RAM /dev/shm size (MB)</label>
            <input type="number" value={memSizeMB} min="32" max="1024" step="32"
              onChange={(e) => setMemSizeMB(parseInt(e.target.value, 10) || 128)} />
          </div>
        </details>
        <button className="primary" disabled={busy || !types.length} onClick={startRun}>
          ▶ Run {types.length} benchmark{types.length !== 1 ? 's' : ''} on {hostId === 'all' ? `${hosts.filter((h) => h.enabled).length} systems` : hosts.find((h) => String(h.id) === hostId)?.name}
        </button>
        {err && <div className="error">{err}</div>}
        {activeCount > 0 && <div className="muted">{activeCount} run(s) in progress…</div>}
      </section>

      <section className="card">
        <h2>Live monitor {mon && <span className="muted">· {mon.cpu != null ? `${mon.cpu.toFixed(0)}% CPU` : ''} {mon.load1 != null ? `· load ${mon.load1}` : ''}</span>}</h2>
        <div className="form-row">
          <label>Watch system</label>
          <select value={monitorHost} onChange={(e) => { stopMonitor(); setMonitorHost(e.target.value); }}>
            <option value="">— none —</option>
            {hosts.filter((h) => h.enabled).map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
          </select>
          {monitorHost && <button onClick={startMonitor}>Start</button>}
          {monitorHost && <button onClick={stopMonitor}>Stop</button>}
        </div>
        {mon ? (
          <div className="mon-grid">
            <Gauge label="CPU" pct={mon.cpu ?? 0} text={mon.cpu != null ? `${mon.cpu.toFixed(0)}%` : '—'} />
            <Gauge label="Memory" pct={mon.memTotalMB ? (mon.memUsedMB / mon.memTotalMB) * 100 : 0}
              text={mon.memUsedMB != null ? `${mon.memUsedMB} / ${mon.memTotalMB} MB` : '—'} />
            <div className="mon-stat">
              <div className="mon-label">Net traffic</div>
              <div className="mon-value">{mon.netRxMBs != null ? `↓ ${(mon.netRxMBs * 8).toFixed(0)} Mbps ↑ ${(mon.netTxMBs * 8).toFixed(0)} Mbps` : '—'}</div>
            </div>
            <Sparkline samples={monSamples} field="cpu" label="CPU history" />
          </div>
        ) : (
          <div className="muted">Pick a system and press Start to watch live CPU / RAM / network (2s refresh).</div>
        )}
      </section>

      <section className="card wide">
        <h2>Runs</h2>
        <div className="run-strip">
          {runList.slice(0, 24).map(([id, r]) => (
            <button key={id} className={`run-chip ${r.status} ${focusRun === id ? 'sel' : ''}`}
              onClick={() => setFocusRun(id)}>
              <span className="dot" /> {r.hostName} · {r.type} <em>{r.status}</em>
              {r.metrics?.length ? <span className="mchip">{r.metrics[r.metrics.length - 1].value.toFixed(1)} {r.metrics[r.metrics.length - 1].unit}</span> : null}
            </button>
          ))}
          {!runList.length && <span className="muted">Launched runs appear here with live output.</span>}
        </div>
        <div className="console" ref={consoleRef}>
          {focused ? (
            focused.lines.length
              ? focused.lines.map((l, i) => <div key={i} className={lineClass(l)}>{l}</div>)
              : <div className="muted">waiting for output…</div>
          ) : <div className="muted">select a run to see its live console</div>}
        </div>
        {focused?.metrics?.length > 0 && (
          <div className="metric-strip">
            {focused.metrics.map((m, i) => (
              <span key={i} className="metric">{m.name.replace(/_/g, ' ')}: <b>{m.value.toFixed(2)} {m.unit}</b></span>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function lineClass(l) {
  if (l.trim().startsWith('✔')) return 'ok';
  if (l.trim().startsWith('✖')) return 'bad';
  if (l.trim().startsWith('▶')) return 'head';
  return '';
}

function Gauge({ label, pct, text }) {
  return (
    <div className="mon-stat">
      <div className="mon-label">{label}</div>
      <div className="bar"><div className="bar-fill" style={{ width: `${Math.min(100, pct)}%` }} /></div>
      <div className="mon-value">{text}</div>
    </div>
  );
}

function Sparkline({ samples, field, label }) {
  const pts = samples.map((s) => s[field]).filter((v) => v != null);
  if (pts.length < 2) return null;
  const w = 240, h = 48, max = Math.max(...pts, 10);
  const step = w / (pts.length - 1);
  const d = pts.map((v, i) => `${i === 0 ? 'M' : 'L'}${(i * step).toFixed(1)},${(h - (v / max) * h).toFixed(1)}`).join(' ');
  return (
    <div className="mon-stat">
      <div className="mon-label">{label} (max {max.toFixed(0)}%)</div>
      <svg width={w} height={h} className="spark"><path d={d} /></svg>
    </div>
  );
}
