import React, { useEffect, useRef, useState } from 'react';
import { api, connectWS } from './api.js';
import HostsTab from './HostsTab.jsx';
import RunTab from './RunTab.jsx';
import HistoryTab from './HistoryTab.jsx';
import UpdatesTab from './UpdatesTab.jsx';
import MapTab from './MapTab.jsx';

export default function App() {
  const [tab, setTab] = useState('run');
  const [hosts, setHosts] = useState([]);
  const [pendingUpdates, setPendingUpdates] = useState(0);
  const [version, setVersion] = useState('');
  const [wsEvents, setWsEvents] = useState([]); // recent non-run events (monitor data etc.)
  const wsRef = useRef(null);
  const monitorBuf = useRef(new Map()); // hostId -> array of samples (max 90)

  useEffect(() => { api.hosts().then(setHosts).catch(console.error); }, []);
  useEffect(() => { fetch('/api/version').then((r) => r.json()).then((v) => setVersion(v.version || '')).catch(() => {}); }, []);

  const refreshPending = () => api.updateStatus().then((s) => setPendingUpdates(s.pending)).catch(() => {});
  useEffect(() => {
    refreshPending();
    const t = setInterval(refreshPending, 10 * 60 * 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const ws = connectWS((msg) => {
      if (msg.type === 'monitor.data') {
        const buf = monitorBuf.current.get(msg.hostId) || [];
        buf.push(msg);
        if (buf.length > 90) buf.shift();
        monitorBuf.current.set(msg.hostId, buf);
      }
      if (msg.type === 'upd.check' && msg.status === 'done') refreshPending();
      setWsEvents((prev) => [...prev.slice(-400), msg]);
    });
    wsRef.current = ws;
    return () => ws.send({ type: 'monitor:stopAll' });
  }, []);

  const refreshHosts = () => api.hosts().then(setHosts).catch(console.error);

  return (
    <div className="app">
      <header>
        <div className="brand">
          <span className="logo">◈</span> CrossBench
          <span className="sub">homelab benchmark hub{version ? ` · v${version}` : ''}</span>
        </div>
        <nav>
          <button className={tab === 'run' ? 'active' : ''} onClick={() => setTab('run')}>Run</button>
          <button className={tab === 'history' ? 'active' : ''} onClick={() => setTab('history')}>History</button>
          <button className={tab === 'updates' ? 'active' : ''} onClick={() => { setTab('updates'); refreshPending(); }}>
            Updates
            {pendingUpdates > 0 && <span className="badge">{pendingUpdates}</span>}
          </button>
          <button className={tab === 'map' ? 'active' : ''} onClick={() => setTab('map')}>Map</button>
          <button className={tab === 'hosts' ? 'active' : ''} onClick={() => setTab('hosts')}>Systems</button>
        </nav>
      </header>
      <main>
        {tab === 'run' && <RunTab hosts={hosts} ws={wsRef} wsEvents={wsEvents} monitorBuf={monitorBuf} />}
        {tab === 'history' && <HistoryTab hosts={hosts} />}
        {tab === 'updates' && <UpdatesTab hosts={hosts} wsEvents={wsEvents} onPendingChange={refreshPending} />}
        {tab === 'map' && <MapTab hosts={hosts} wsEvents={wsEvents} onRefreshHosts={refreshHosts} setTab={setTab} />}
        {tab === 'hosts' && <HostsTab hosts={hosts} refresh={refreshHosts} wsEvents={wsEvents} />}
      </main>
    </div>
  );
}
