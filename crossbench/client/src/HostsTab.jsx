import React, { useEffect, useMemo, useRef, useState } from 'react';
import { api } from './api.js';

const empty = {
  name: '', hostname: '', port: 22, username: 'root',
  auth: 'key', key_path: '', key_pem: '', password: '', sudo_password: '', tags: '', pushKey: true,
};

const TOOLS = ['sysbench', 'fio', 'iperf3', 'openssl', 'curl', 'wget', 'nvidia-smi', 'gpu-burn'];

export default function HostsTab({ hosts, refresh, wsEvents }) {
  const [form, setForm] = useState(empty);
  const [msg, setMsg] = useState(null); // {kind, text}
  const [busy, setBusy] = useState(null); // hostId while action runs
  const [pubKey, setPubKey] = useState('');
  const [provLog, setProvLog] = useState([]);
  const seen = useRef(0);
  const provRef = useRef(null);

  useEffect(() => { api.publicKey().then((k) => setPubKey(k.publicKey)).catch(() => {}); }, []);

  useEffect(() => {
    const fresh = wsEvents.slice(seen.current).filter((e) => e.type === 'prov.log');
    seen.current = wsEvents.length;
    if (fresh.length) setProvLog((prev) => [...prev.slice(-300), ...fresh]);
  }, [wsEvents]);

  useEffect(() => {
    const el = provRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [provLog.length]);

  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }));

  const add = async () => {
    setMsg(null);
    try {
      const h = await api.addHost(form);
      let extra = '';
      if (form.auth === 'password' && form.pushKey) {
        setBusy(h.id);
        try {
          const r = await api.installKey(h.id, form.password);
          extra = ` · CrossBench key installed ✓ (password forgotten)`;
        } catch (e) {
          extra = ` · key push failed: ${e.message}`;
        } finally { setBusy(null); }
      }
      setForm(empty);
      setMsg({ kind: 'ok', text: `Added ${h.name}${extra}. Press Tools to install benchmark tools automatically.` });
      refresh();
    } catch (e) { setMsg({ kind: 'err', text: e.message }); }
  };

  const del = async (id) => {
    if (!confirm('Remove this system? Benchmark history is kept.')) return;
    await api.deleteHost(id);
    refresh();
  };

  const test = async (id) => {
    setBusy(id);
    try {
      const r = await api.testHost(id);
      setMsg({ kind: 'ok', text: `✓ ${r.name || ''} reachable — OS: ${r.os} · tools: ${Object.keys(r.caps || {}).filter((k) => r.caps[k]).join(', ') || 'none'}` });
    } catch (e) {
      setMsg({ kind: 'err', text: `✗ ${e.message}` });
    } finally { setBusy(null); refresh(); }
  };

  const tools = async (id) => {
    setBusy(id);
    setMsg({ kind: 'ok', text: 'Installing benchmark tools on target… watch the provision log below.' });
    try {
      const r = await api.provisionHost(id, 'recommended');
      const parts = [];
      if (r.installed?.length) parts.push(`installed: ${r.installed.join(', ')}`);
      if (r.failed?.length) parts.push(`failed: ${r.failed.join(', ')}`);
      if (!parts.length) parts.push('all tools already present');
      setMsg({ kind: r.ok ? 'ok' : 'err', text: `Tool setup finished — ${parts.join(' · ')}` });
    } catch (e) {
      setMsg({ kind: 'err', text: `✖ tool setup failed: ${e.message}` });
    } finally { setBusy(null); refresh(); }
  };

  const pushKey = async (id) => {
    const pw = prompt('One-time SSH password for this host (used only to install CrossBench\u2019s key, then forgotten):');
    if (pw == null) return;
    setBusy(id);
    try {
      await api.installKey(id, pw);
      setMsg({ kind: 'ok', text: '✓ CrossBench key installed — future connections use the key, password removed from the database.' });
    } catch (e) {
      setMsg({ kind: 'err', text: `✖ ${e.message}` });
    } finally { setBusy(null); refresh(); }
  };

  const setSudo = async (id, current) => {
    const pw = prompt(`Sudo password for ${hostName(id)}\n(used with "sudo -S" for tool installs & OS updates; leave empty to remove):\n\nTip: on Linux, 'user ALL=(ALL) NOPASSWD: ALL' in sudoers works too, without storing any password.`);
    if (pw == null) return;
    setBusy(id);
    try {
      await api.updateHost(id, { sudo_password: pw || null });
      setMsg({ kind: 'ok', text: pw ? '✓ Sudo password saved — installs and updates will now run privileged.' : 'Sudo password removed.' });
    } catch (e) {
      setMsg({ kind: 'err', text: `✖ ${e.message}` });
    } finally { setBusy(null); refresh(); }
  };

  const hostName = useMemo(() => {
    const m = new Map(hosts.map((h) => [h.id, h.name]));
    return (id) => m.get(id) || `#${id}`;
  }, [hosts]);

  return (
    <div className="grid-2col">
      <section className="card">
        <h2>Add a system</h2>
        <p className="muted">Anything with SSH: Proxmox (root), Linux boxes, pfSense/OPNsense, switches with a shell.
          CrossBench uses its own SSH key and installs the benchmark tools for you.</p>
        <div className="form-grid">
          <label>Name<input value={form.name} onChange={set('name')} placeholder="pve1, nas, router…" /></label>
          <label>Hostname or IP<input value={form.hostname} onChange={set('hostname')} placeholder="192.168.1.10 or pve1.lab" /></label>
          <label>Port<input type="number" value={form.port} onChange={set('port')} /></label>
          <label>Username<input value={form.username} onChange={set('username')} placeholder="root" /></label>
          <label>Auth
            <select value={form.auth} onChange={set('auth')}>
              <option value="key">SSH key</option>
              <option value="password">Password (CrossBench pushes its own key)</option>
            </select>
          </label>
          {form.auth === 'key' ? (
            <>
              <label>Key path (optional, else CrossBench key)<input value={form.key_path} onChange={set('key_path')} placeholder="~/.ssh/id_ed25519" /></label>
              <label className="span2">…or paste private key<textarea rows="3" value={form.key_pem} onChange={set('key_pem')} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" /></label>
            </>
          ) : (
            <>
              <label>Password<input type="password" value={form.password} onChange={set('password')} /></label>
              <label className="span2"><input type="checkbox" checked={form.pushKey} onChange={set('pushKey')} />
                {' '}Install CrossBench's SSH key on the target (recommended — password is then forgotten)</label>
            </>
          )}
          <label>Sudo password (optional)<input type="password" value={form.sudo_password} onChange={set('sudo_password')} placeholder="only if login user is not root" /></label>
          <label>Notes / tags<input value={form.tags} onChange={set('tags')} placeholder="proxmox, nas, firewall…" /></label>
        </div>
        <button className="primary" onClick={add}>+ Add system</button>
        {msg && <div className={msg.kind === 'ok' ? 'ok-text' : 'error'}>{msg.text}</div>}
        {pubKey && (
          <details className="adv">
            <summary>CrossBench public key (for manual authorization)</summary>
            <code className="pubkey">{pubKey}</code>
          </details>
        )}
      </section>

      <section className="card">
        <h2>Systems ({hosts.length})</h2>
        <table className="tbl">
          <thead><tr><th>Name</th><th>Address</th><th>Auth</th><th>Detected tools</th><th></th></tr></thead>
          <tbody>
            {hosts.map((h) => {
              const caps = h.caps || {};
              const have = TOOLS.filter((t) => caps[t]);
              return (
                <tr key={h.id}>
                  <td><b>{h.name}</b>{h.tags ? <div className="muted">{h.tags}</div> : null}
                    {h.os_type !== 'unknown' ? <div className="muted">{h.os_type}</div> : null}</td>
                  <td>{h.hostname}:{h.port}<div className="muted">{h.username} · {h.auth}</div></td>
                  <td>{h.auth === 'key' && !h.key_path ? <span className="tag">crossbench key</span> : h.auth}
                    {h.sudo_set ? <div><span className="tag">sudo pw ✓</span></div> : null}</td>
                  <td className="caps-cell">
                    {have.length
                      ? have.map((t) => <span key={t} className="cap-on">{t}</span>)
                      : <span className="muted">not tested yet</span>}
                  </td>
                  <td className="row-actions">
                    <button title="Check SSH access + detect tools" onClick={() => test(h.id)} disabled={busy === h.id}>Test</button>
                    <button title="Install sysbench, fio, iperf3, curl…" onClick={() => tools(h.id)} disabled={busy === h.id}>🔧 Tools</button>
                    <button title="Set / change the sudo password used for privileged operations" onClick={() => setSudo(h.id)} disabled={busy === h.id}>Sudo</button>
                    {h.auth === 'password' && <button title="Push CrossBench SSH key" onClick={() => pushKey(h.id)} disabled={busy === h.id}>Key</button>}
                    <button className="danger" onClick={() => del(h.id)}>✕</button>
                  </td>
                </tr>
              );
            })}
            {!hosts.length && <tr><td colSpan="5" className="muted">No systems yet — add your first one.</td></tr>}
          </tbody>
        </table>
      </section>

      {provLog.length > 0 && (
        <section className="card wide">
          <h2>Provision log</h2>
          <div className="console" ref={provRef} style={{ height: 200 }}>
            {provLog.map((e, i) => <div key={i} className={lineClass(e.line)}>[{hostName(e.hostId)}] {e.line}</div>)}
          </div>
        </section>
      )}
    </div>
  );
}

function lineClass(l) {
  if ((l || '').trim().startsWith('✔')) return 'ok';
  if ((l || '').trim().startsWith('✖')) return 'bad';
  if ((l || '').trim().startsWith('▶') || (l || '').startsWith('detected') || (l || '').startsWith('done')) return 'head';
  return '';
}
