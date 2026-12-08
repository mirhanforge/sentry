import React, { useEffect, useMemo, useRef, useState } from 'react';
import { api } from './api.js';

export default function UpdatesTab({ hosts, wsEvents, onPendingChange }) {
  const [statuses, setStatuses] = useState(new Map()); // hostId -> status
  const [busy, setBusy] = useState(new Set());
  const [logs, setLogs] = useState([]);
  const [intervalH, setIntervalH] = useState(12);
  const [msg, setMsg] = useState(null);
  const [rebootAfter, setRebootAfter] = useState(new Set());
  const seen = useRef(0);
  const consoleRef = useRef(null);

  const refresh = () => {
    api.updateStatus().then((s) => {
      setStatuses(new Map(s.statuses.map((st) => [st.hostId, st])));
      onPendingChange?.();
    }).catch(console.error);
  };

  useEffect(() => {
    refresh();
    api.settings().then((s) => setIntervalH(s.update_check_interval_hours ?? 0)).catch(() => {});
  }, []);

  // WS: logs + status refresh on done events
  useEffect(() => {
    const fresh = wsEvents.slice(seen.current);
    seen.current = wsEvents.length;
    let dirty = false;
    const newLogs = [];
    for (const ev of fresh) {
      if (ev.type === 'upd.log') newLogs.push(ev);
      if (ev.type === 'upd.check' || ev.type === 'upd.apply') {
        dirty = true;
        setBusy((prev) => {
          const n = new Set(prev);
          if (ev.status === 'running') n.add(`${ev.hostId}`);
          else n.delete(`${ev.hostId}`);
          return n;
        });
      }
    }
    if (newLogs.length) setLogs((prev) => [...prev.slice(-500), ...newLogs]);
    if (dirty) refresh();
  }, [wsEvents]);

  useEffect(() => {
    const el = consoleRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [logs.length]);

  const hostName = useMemo(() => {
    const m = new Map(hosts.map((h) => [h.id, h.name]));
    return (id) => m.get(id) || `#${id}`;
  }, [hosts]);

  const setBusyFor = (id, on) => setBusy((prev) => {
    const n = new Set(prev);
    on ? n.add(`${id}`) : n.delete(`${id}`);
    return n;
  });

  const checkAll = async () => {
    setMsg({ kind: 'ok', text: 'Checking all systems…' });
    try { await api.checkUpdates({ all: true }); } catch (e) { setMsg({ kind: 'err', text: e.message }); }
  };
  const checkOne = (id) => api.checkUpdates({ hostId: id }).catch((e) => setMsg({ kind: 'err', text: e.message }));

  const saveInterval = (v) => {
    setIntervalH(v);
    api.saveSettings({ update_check_interval_hours: v }).catch(() => {});
  };

  const applySystem = (id) => {
    if (!confirm(`Run the full system package update on ${hostName(id)}?${rebootAfter.has(id) ? ' The system will REBOOT afterwards.' : ''}`)) return;
    setBusyFor(id, true);
    api.applyUpdate({ hostId: id, job: { kind: 'system', reboot: rebootAfter.has(id) } })
      .catch((e) => { setMsg({ kind: 'err', text: e.message }); setBusyFor(id, false); });
  };

  const applyContainer = (id, container) => {
    if (!confirm(`Update container "${container.name}" on ${hostName(id)}?\n\n${container.compose ? `Handled via docker compose (${container.compose}).` : 'The container will be pulled, backed up and recreated with its current config.'}`)) return;
    setBusyFor(id, true);
    api.applyUpdate({ hostId: id, job: { kind: 'docker', container } })
      .catch((e) => { setMsg({ kind: 'err', text: e.message }); setBusyFor(id, false); });
  };

  const applyAllContainers = (id, st) => {
    const pend = (st.docker?.containers || []).filter((c) => c.status === 'update');
    if (!pend.length) return;
    if (!confirm(`Update ${pend.length} container(s) on ${hostName(id)} (sequentially)?`)) return;
    setBusyFor(id, true);
    (async () => {
      for (const c of pend) {
        try { await api.applyUpdate({ hostId: id, job: { kind: 'docker', container: c } }); } catch { /* logged via ws */ }
      }
    })();
  };

  const enabled = hosts.filter((h) => h.enabled);

  return (
    <div className="updates-grid">
      <section className="card wide upd-header">
        <h2>Updates dashboard
          {pendingOf(statuses) > 0 && <span className="badge big">{pendingOf(statuses)} pending</span>}
        </h2>
        <div className="form-row">
          <button className="primary" onClick={checkAll}>↻ Check all systems</button>
          <label>Auto-check every</label>
          <select value={intervalH} onChange={(e) => saveInterval(parseFloat(e.target.value))}>
            <option value={0}>off</option>
            <option value={1}>1 hour</option>
            <option value={6}>6 hours</option>
            <option value={12}>12 hours</option>
            <option value={24}>24 hours</option>
          </select>
          <label className="toggle-row" style={{ margin: 0 }}>
            <input type="checkbox" checked={rebootAfter.size > 0}
              onChange={(e) => setRebootAfter(e.target.checked ? new Set(enabled.map((h) => h.id)) : new Set())} />
            reboot systems after OS updates
          </label>
        </div>
        {msg && <div className={msg.kind === 'ok' ? 'ok-text' : 'error'}>{msg.text}</div>}
      </section>

      {enabled.map((h) => {
        const st = statuses.get(h.id);
        const sys = st?.system;
        const docker = st?.docker;
        const pendingC = (docker?.containers || []).filter((c) => c.status === 'update');
        const isBusy = busy.has(`${h.id}`);
        return (
          <section className="card" key={h.id}>
            <div className="upd-card-head">
              <div>
                <b>{h.name}</b> <span className="muted">{h.hostname}</span>
                <div className="muted">{st ? `checked ${st.checkedAt}` : 'never checked'}</div>
              </div>
              <div className="row-actions">
                <button onClick={() => checkOne(h.id)} disabled={isBusy}>↻ Check</button>
                <button onClick={() => applySystem(h.id)} disabled={isBusy || !sys?.count}>⬆ Update OS</button>
                <button onClick={() => applyAllContainers(h.id, st)} disabled={isBusy || !pendingC.length}>⬆ Update containers</button>
              </div>
            </div>

            {st?.error && <div className="error">✖ {st.error}</div>}

            <div className="upd-section">
              <span className="upd-label">System{sys?.pm ? ` (${sys.pm})` : ''}</span>
              {!st ? <span className="muted">press Check</span>
                : !sys ? <span className="muted">no supported package manager</span>
                : sys.count === 0 ? <span className="pill ok">✓ up to date</span>
                : <span className="pill warn">{sys.count} update{sys.count > 1 ? 's' : ''}</span>}
              {sys?.count > 0 && (
                <details className="adv">
                  <summary>{sys.count} package{sys.count > 1 ? 's' : ''}</summary>
                  <div className="pkg-list">
                    {sys.packages.slice(0, 60).map((p, i) => (
                      <div key={i}><code>{p.name}</code> <span className="muted">{p.from && `${p.from} → `}</span><b>{p.to}</b></div>
                    ))}
                    {sys.count > 60 && <div className="muted">…and {sys.count - 60} more</div>}
                  </div>
                </details>
              )}
            </div>

            {docker && (
              <div className="upd-section">
                <span className="upd-label">Docker</span>
                {docker.containers.length === 0 && <span className="muted">no containers</span>}
                <table className="tbl small">
                  <tbody>
                    {docker.containers.map((c) => (
                      <tr key={c.name}>
                        <td><b>{c.name}</b>{c.compose ? <div className="muted">compose: {c.compose}</div> : null}</td>
                        <td className="muted">{c.image}</td>
                        <td>
                          {c.status === 'update' && <span className="pill warn">update <code>{c.localShort}→{c.latestShort}</code></span>}
                          {c.status === 'latest' && <span className="pill ok">✓ latest</span>}
                          {c.status === 'unknown' && <span className="pill unknown" title="registry digest not comparable (private registry, auth, or :latest tag)">?</span>}
                        </td>
                        <td>{c.status === 'update' &&
                          <button onClick={() => applyContainer(h.id, c)} disabled={isBusy}>⬆</button>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        );
      })}

      {logs.length > 0 && (
        <section className="card wide">
          <h2>Update log</h2>
          <div className="console" ref={consoleRef} style={{ height: 260 }}>
            {logs.map((e, i) => <div key={i} className={lineClass(e.line)}>[{hostName(e.hostId)}] {e.line}</div>)}
          </div>
        </section>
      )}
    </div>
  );
}

function pendingOf(statuses) {
  let n = 0;
  for (const st of statuses.values()) {
    n += st.system?.count || 0;
    n += (st.docker?.containers || []).filter((c) => c.status === 'update').length;
  }
  return n;
}

function lineClass(l) {
  const t = (l || '').trim();
  if (t.startsWith('✔')) return 'ok';
  if (t.startsWith('✖')) return 'bad';
  if (t.startsWith('▶')) return 'head';
  return '';
}
