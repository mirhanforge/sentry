import React, { useEffect, useMemo, useRef, useState } from 'react';
import { forceSimulation, forceLink, forceManyBody, forceCollide, forceX, forceY } from 'd3-force';
import { api } from './api.js';

// visual vocabulary for device kinds
const KIND = {
  segment:    { c: '#5b6472', g: '▤', r: 26, name: 'subnet' },
  wan:        { c: '#475569', g: '∞', r: 20, name: 'internet' },
  router:     { c: '#f97316', g: 'R', r: 18, name: 'router/gateway' },
  switch:     { c: '#eab308', g: 'S', r: 16, name: 'switch/ap' },
  'pve-node': { c: '#e11d48', g: 'P', r: 22, name: 'proxmox node' },
  bridge:     { c: '#a855f7', g: 'B', r: 12, name: 'bridge/vlan' },
  vm:         { c: '#38bdf8', g: 'V', r: 14, name: 'virtual machine' },
  container:  { c: '#2dd4bf', g: 'C', r: 12, name: 'lxc container' },
  host:       { c: '#9aa7b6', g: 'H', r: 13, name: 'host' },
  nas:        { c: '#60a5fa', g: 'D', r: 15, name: 'nas/storage' },
  printer:    { c: '#c084fc', g: 'T', r: 13, name: 'printer' },
  camera:     { c: '#f472b6', g: 'K', r: 12, name: 'camera' },
  pi:         { c: '#a3e635', g: 'π', r: 12, name: 'raspberry pi' },
  iot:        { c: '#fbbf24', g: 'I', r: 11, name: 'iot' },
};
const kindOf = (n) => KIND[n.kind] || KIND.host;

const linkStyle = {
  lan: { stroke: '#3d4552', width: 1.2, dash: '' },
  virtual: { stroke: '#e11d48', width: 1.1, dash: '4 3' },
  physical: { stroke: '#a855f7', width: 1.1, dash: '2 3' },
  wan: { stroke: '#64748b', width: 1.4, dash: '6 4' },
};

export default function MapTab({ hosts, wsEvents, onRefreshHosts, setTab }) {
  const [topo, setTopo] = useState(null);
  const [history, setHistory] = useState([]);
  const [facts, setFacts] = useState(null);
  const [logs, setLogs] = useState([]);
  const [scanning, setScanning] = useState(false);
  const [sel, setSel] = useState(null);
  const [subnets, setSubnets] = useState('');
  const [source, setSource] = useState('auto');
  const [mode, setMode] = useState('ports');
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const [size, setSize] = useState({ w: 900, h: 560 });
  const [addForm, setAddForm] = useState(null);
  const [msg, setMsg] = useState(null);
  const [tick, setTick] = useState(0);

  const seen = useRef(0);
  const graphRef = useRef(null);
  const wrapRef = useRef(null);
  const svgRef = useRef(null);
  const consoleRef = useRef(null);
  const dragRef = useRef(null);
  const viewRef = useRef(view);
  viewRef.current = view;

  // ---- load ----
  const refresh = () => api.networkTopology().then((d) => {
    setTopo(d.topology); setHistory(d.history || []);
    if (d.topology) {
      setSubnets((s) => s || (d.topology.segments || []).join(', '));
    }
  }).catch((e) => setMsg({ kind: 'err', text: e.message }));

  useEffect(() => {
    refresh();
    api.networkLocalFacts().then(setFacts).catch(() => {});
    api.settings().then((s) => {
      setSubnets(s.net_scan_subnets || '');
      setSource(s.net_scan_source || 'auto');
      setMode(s.net_scan_mode || 'ports');
    }).catch(() => {});
  }, []);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setSize({ w: e.contentRect.width, h: Math.max(420, e.contentRect.height) }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // ---- websocket: logs + topology updates ----
  useEffect(() => {
    const fresh = wsEvents.slice(seen.current);
    seen.current = wsEvents.length;
    const newLogs = [];
    let gotTopo = false;
    for (const ev of fresh) {
      if (ev.type === 'net.log') newLogs.push(ev);
      if (ev.type === 'net.topology') { gotTopo = true; setScanning(false); }
      if (ev.type === 'net.error') { setScanning(false); setMsg({ kind: 'err', text: ev.error }); }
    }
    if (newLogs.length) setLogs((prev) => [...prev.slice(-400), ...newLogs]);
    if (gotTopo) refresh();
  }, [wsEvents]);

  useEffect(() => {
    const el = consoleRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [logs.length]);

  // ---- layout: pre-run the force simulation, then render statically ----
  useEffect(() => {
    if (!topo || !topo.nodes?.length) { graphRef.current = null; setTick((t) => t + 1); return; }
    const prev = new Map((graphRef.current?.nodes || []).map((n) => [n.id, n]));
    const nodes = topo.nodes.map((n) => {
      const p = prev.get(n.id);
      return { ...n, x: p ? p.x : (Math.random() - 0.5) * 500, y: p ? p.y : (Math.random() - 0.5) * 400 };
    });
    const links = topo.links.map((l) => ({ ...l }));
    const sim = forceSimulation(nodes)
      .force('link', forceLink(links).id((d) => d.id)
        .distance((l) => ({ lan: 74, virtual: 58, physical: 44, wan: 100 }[l.kind] || 70)).strength(0.55))
      .force('charge', forceManyBody().strength(-320))
      .force('collide', forceCollide().radius((d) => kindOf(d).r + 16))
      .force('x', forceX(0).strength(0.035))
      .force('y', forceY(0).strength(0.05))
      .stop();
    for (let i = 0; i < 340; i++) sim.tick();
    sim.stop();
    graphRef.current = { nodes, links };
    // fit to viewport
    const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
    const minX = Math.min(...xs), maxX = Math.max(...xs), minY = Math.min(...ys), maxY = Math.max(...ys);
    const w = Math.max(maxX - minX, 100) + 140, h = Math.max(maxY - minY, 100) + 140;
    const k = Math.min(1.5, Math.max(0.25, Math.min(size.w / w, size.h / h)));
    setView({ k, x: size.w / 2 - ((minX + maxX) / 2) * k, y: size.h / 2 - ((minY + maxY) / 2) * k });
    setTick((t) => t + 1);
  }, [topo]);

  const graph = graphRef.current;

  // ---- pan / zoom / drag ----
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (e) => {
      e.preventDefault();
      const v = viewRef.current;
      const k = Math.min(3, Math.max(0.2, v.k * (1 - e.deltaY * 0.0016)));
      const rect = svg.getBoundingClientRect();
      const px = e.clientX - rect.left, py = e.clientY - rect.top;
      setView({ k, x: px - ((px - v.x) / v.k) * k, y: py - ((py - v.y) / v.k) * k });
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, [size]);

  useEffect(() => {
    const move = (e) => {
      const d = dragRef.current;
      if (!d) return;
      const dx = e.clientX - d.sx, dy = e.clientY - d.sy;
      if (d.node) {
        d.node.x = d.ox + dx / viewRef.current.k;
        d.node.y = d.oy + dy / viewRef.current.k;
        setTick((t) => t + 1);
      } else {
        setView((v) => ({ ...v, x: d.vx + dx, y: d.vy + dy }));
      }
    };
    const up = () => { dragRef.current = null; };
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', up);
    return () => { window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', up); };
  }, []);

  const startDrag = (e, node) => {
    e.stopPropagation();
    dragRef.current = node
      ? { node, sx: e.clientX, sy: e.clientY, ox: node.x, oy: node.y }
      : { node: null, sx: e.clientX, sy: e.clientY, vx: viewRef.current.x, vy: viewRef.current.y };
    if (node) setSel(node);
  };

  // ---- actions ----
  const doScan = async () => {
    setScanning(true); setLogs([]); setMsg(null);
    await api.saveSettings({ net_scan_subnets: subnets, net_scan_source: source, net_scan_mode: mode }).catch(() => {});
    try {
      await api.networkScan({ subnets: subnets.split(/[,\s]+/).filter(Boolean), source, mode });
    } catch (e) {
      setScanning(false); setMsg({ kind: 'err', text: e.message });
    }
  };

  const addSystem = async (node) => {
    const f = addForm;
    try {
      const h = await api.addHost({
        name: f.name || node.label, hostname: node.ip, port: 22,
        username: f.username || 'root', auth: f.auth || 'key',
        password: f.auth === 'password' ? f.password : undefined,
        sudo_password: f.sudo_password || undefined,
        tags: node.kind === 'pve-node' ? 'proxmox' : '',
      });
      setMsg({ kind: 'ok', text: `✓ ${h.name} added — run a scan to link it on the map.` });
      setAddForm(null); setSel(null);
      onRefreshHosts?.();
      refresh();
    } catch (e) { setMsg({ kind: 'err', text: e.message }); }
  };

  const counts = topo?.counts || {};
  const legend = Object.entries(KIND).filter(([k]) => counts[k]);

  return (
    <div className="map-grid">
      <section className="card map-controls">
        <div className="upd-card-head">
          <div>
            <h3>Network map</h3>
            <div className="muted">
              {topo
                ? `${topo.nodes.length} nodes · ${topo.links.length} links · scanned ${new Date(topo.generatedAt).toLocaleString()} · via ${topo.source}`
                : 'No map yet — run a scan. Nmap (auto-installed on a privileged source) + Proxmox inventory are merged into one graph.'}
            </div>
          </div>
          <button className="primary" onClick={doScan} disabled={scanning}>{scanning ? 'Scanning…' : '🔍 Scan network'}</button>
        </div>

        <div className="form-row">
          <label>Subnets / VLANs
            <input value={subnets} onChange={(e) => setSubnets(e.target.value)} placeholder="192.168.1.0/24, 10.10.20.0/24 (blank = scan source's own networks)" />
          </label>
          <label>Scan source
            <select value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="auto">auto (prefer Proxmox/root)</option>
              <option value="local">this machine (CrossBench host)</option>
              {hosts.map((h) => <option key={h.id} value={h.id}>{h.name} ({h.hostname})</option>)}
            </select>
          </label>
          <label>Depth
            <select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="ports">hosts + ports (top 100)</option>
              <option value="ping">hosts only (fast)</option>
            </select>
          </label>
        </div>

        {msg && <div className={msg.kind === 'ok' ? 'ok-text' : 'error'}>{msg.text}</div>}

        <div className="map-legend">
          {legend.map(([k, v]) => <span key={k} className="lg"><i style={{ background: v.c }} />{v.name} <b>{counts[k]}</b></span>)}
        </div>

        <div className="map-svg-wrap" ref={wrapRef}>
          {graph && graph.nodes.length ? (
            <svg ref={svgRef} width={size.w} height={size.h} onPointerDown={(e) => { startDrag(e, null); setSel(null); }}>
              <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
                {graph.links.map((l, i) => {
                  const a = l.source, b = l.target;
                  if (!a || !b || a.x == null || b.x == null) return null;
                  const st = linkStyle[l.kind] || linkStyle.lan;
                  return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={st.stroke} strokeWidth={st.width} strokeDasharray={st.dash} />;
                })}
                {graph.nodes.map((n) => {
                  const v = kindOf(n);
                  const isSel = sel && sel.id === n.id;
                  return (
                    <g key={n.id} transform={`translate(${n.x},${n.y})`} className="map-node"
                       onPointerDown={(e) => startDrag(e, n)}>
                      {n.kind === 'segment'
                        ? <rect x={-v.r} y={-v.r * 0.6} width={v.r * 2} height={v.r * 1.2} rx={6}
                            fill={v.c} fillOpacity={isSel ? 0.55 : 0.3} stroke={isSel ? '#fff' : v.c} strokeWidth={isSel ? 2 : 1.2} />
                        : <>
                          <circle r={v.r} fill={v.c} fillOpacity={n.status === 'stopped' ? 0.2 : 0.32}
                            stroke={isSel ? '#fff' : v.c} strokeWidth={isSel ? 2.2 : 1.4}
                            strokeDasharray={n.status === 'stopped' ? '3 3' : ''} />
                          <text className="glyph" textAnchor="middle" dy="0.35em">{v.g}</text>
                        </>}
                      {n.hostId ? <circle r={3} cx={v.r - 2} cy={-v.r + 2} fill="#4ade80" /> : null}
                      <text className="nlabel" textAnchor="middle" y={v.r + 13}>{n.label}</text>
                      {n.ip && n.kind !== 'segment' ? <text className="nip" textAnchor="middle" y={v.r + 25}>{n.ip}</text> : null}
                    </g>
                  );
                })}
              </g>
            </svg>
          ) : (
            <div className="map-empty muted">
              Nothing drawn yet. Pick subnets and press <b>Scan network</b>.<br />
              Add your Proxmox node(s) under <b>Systems</b> so VM/CT names, MACs and bridges can be matched.
            </div>
          )}
        </div>
      </section>

      <aside className="map-side">
        <section className="card">
          <h3>{sel ? kindOf(sel).name : 'Details'}</h3>
          {!sel && <div className="muted">Click a node on the map.</div>}
          {sel && (
            <div className="map-detail">
              <div className="detail-title" style={{ borderColor: kindOf(sel).c }}>
                <b>{sel.label}</b><span className="muted">{sel.ip || 'no ip'}</span>
              </div>
              <dl>
                {sel.mac && <><dt>MAC</dt><dd>{sel.mac}{sel.vendor ? ` · ${sel.vendor}` : ''}</dd></>}
                {sel.vmid && <><dt>Proxmox</dt><dd>{sel.vmid} on {sel.node}{sel.status ? ` · ${sel.status}` : ''}</dd></>}
                {sel.bridge && <><dt>bridge</dt><dd>{sel.bridge}</dd></>}
                {sel.os && <><dt>OS (nmap)</dt><dd>{sel.os}</dd></>}
                {sel.sources && <><dt>sources</dt><dd>{sel.sources.join(', ')}</dd></>}
                {sel.hostId ? <><dt>CrossBench</dt><dd className="ok-text">managed — system #{sel.hostId}</dd></> : null}
              </dl>
              {sel.ports?.length ? (
                <table className="tbl small">
                  <thead><tr><th>port</th><th>service</th><th>product</th></tr></thead>
                  <tbody>{sel.ports.map((p) => <tr key={`${p.proto}${p.port}`}><td>{p.port}/{p.proto}</td><td>{p.service || '-'}</td><td>{[p.product, p.version].filter(Boolean).join(' ') || '-'}</td></tr>)}</tbody>
                </table>
              ) : <div className="muted">no open ports found</div>}

              {sel.hostId ? (
                <div className="row-actions">
                  <button className="primary" onClick={() => setTab('run')}>▶ Benchmark</button>
                  <button onClick={() => setTab('updates')}>Updates</button>
                </div>
              ) : sel.ip ? (
                addForm ? (
                  <div className="add-form">
                    <div className="upd-label">add as system</div>
                    <label>Name<input value={addForm.name} onChange={(e) => setAddForm({ ...addForm, name: e.target.value })} /></label>
                    <label>SSH user<input value={addForm.username} onChange={(e) => setAddForm({ ...addForm, username: e.target.value })} /></label>
                    <label>Auth
                      <select value={addForm.auth} onChange={(e) => setAddForm({ ...addForm, auth: e.target.value })}>
                        <option value="key">CrossBench key</option>
                        <option value="password">password (one-time, to install the key)</option>
                      </select>
                    </label>
                    {addForm.auth === 'password' && <label>Password<input type="password" value={addForm.password} onChange={(e) => setAddForm({ ...addForm, password: e.target.value })} /></label>}
                    <label>Sudo password (optional)<input type="password" value={addForm.sudo_password} onChange={(e) => setAddForm({ ...addForm, sudo_password: e.target.value })} /></label>
                    <div className="row-actions">
                      <button className="primary" onClick={addSystem}>Add</button>
                      <button onClick={() => setAddForm(null)}>Cancel</button>
                    </div>
                  </div>
                ) : (
                  <div className="row-actions">
                    <button onClick={() => setAddForm({ name: sel.label, hostname: sel.ip, username: 'root', auth: 'key', password: '', sudo_password: '' })}>+ Add as system</button>
                  </div>
                )
              ) : null}
            </div>
          )}
        </section>

        <section className="card">
          <h3>Getting the full view</h3>
          <ul className="map-check">
            <li className={facts?.nmap ? 'ok-text' : 'warn-text'}>
              {facts?.nmap ? `✓ nmap on the CrossBench host (${facts.nmap})` : '✖ nmap not on this machine — it is installed automatically on the scan source when that system has root or a sudo password'}
            </li>
            <li className={counts['pve-node'] ? 'ok-text' : 'warn-text'}>
              {counts['pve-node'] ? `✓ ${counts['pve-node']} Proxmox node(s) read via pvesh` : '○ add your Proxmox node(s) under Systems (root, or a user + sudo password) to pull VMs, CTs, MACs and bridges'}
            </li>
            <li className="muted">○ list every VLAN/subnet above (e.g. 192.168.10.0/24) — the map only sees what it scans</li>
            <li className="muted">○ enable the QEMU guest agent on VMs so PVE reports their IPs</li>
            <li className="muted">○ switch SSH/SNMP would be needed for per-port cabling; ARP + bridges give the L2/L3 view you have today</li>
          </ul>
          {facts && (
            <div className="muted small-text">
              {facts.hostname} · {facts.interfaces.map((i) => i.addrs.join('/')).join(', ') || 'no ipv4'} ·
              gw {facts.gateways.join(', ') || '—'} · arp {facts.arp.length}
              {facts.pveLocal ? ' · this machine is a PVE node' : ''}
            </div>
          )}
        </section>

        {history.length > 1 && (
          <section className="card">
            <h3>Scan history</h3>
            <table className="tbl small">
              <thead><tr><th>when</th><th>source</th><th>nodes</th><th>guests</th></tr></thead>
              <tbody>{history.map((h) => <tr key={h.id}><td>{new Date(h.createdAt).toLocaleString()}</td><td>{h.source}</td><td>{h.nodes}</td><td>{h.guests}</td></tr>)}</tbody>
            </table>
          </section>
        )}
      </aside>

      <section className="card wide map-console">
        <h3>Scan log</h3>
        <pre ref={consoleRef} className="console">{logs.length ? logs.map((l) => l.line).join('\n') : 'idle'}</pre>
      </section>
    </div>
  );
}
