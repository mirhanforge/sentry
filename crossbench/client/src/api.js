async function j(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `${res.status} ${res.statusText}`);
  return data;
}

export const api = {
  hosts: () => j('/api/hosts'),
  addHost: (h) => j('/api/hosts', { method: 'POST', body: h }),
  updateHost: (id, h) => j(`/api/hosts/${id}`, { method: 'PUT', body: h }),
  deleteHost: (id) => j(`/api/hosts/${id}`, { method: 'DELETE' }),
  testHost: (id) => j(`/api/hosts/${id}/test`, { method: 'POST' }),
  provisionHost: (id, tools = 'recommended') => j(`/api/hosts/${id}/provision`, { method: 'POST', body: { tools } }),
  installKey: (id, password) => j(`/api/hosts/${id}/install-key`, { method: 'POST', body: { password } }),
  publicKey: () => j('/api/keys'),
  run: (body) => j('/api/runs', { method: 'POST', body }),
  runs: (limit = 50) => j(`/api/runs?limit=${limit}`),
  runDetail: (id) => j(`/api/runs/${id}`),
  metricNames: () => j('/api/metric-names'),
  history: (name, hostId) => j(`/api/history?name=${encodeURIComponent(name)}&hostId=${hostId || 0}`),
  settings: () => j('/api/settings'),
  saveSettings: (s) => j('/api/settings', { method: 'PUT', body: s }),
  updateStatus: () => j('/api/updates/status'),
  checkUpdates: (body) => j('/api/updates/check', { method: 'POST', body }),
  applyUpdate: (body) => j('/api/updates/apply', { method: 'POST', body }),
  networkTopology: () => j('/api/network/topology'),
  networkLocalFacts: () => j('/api/network/local-facts'),
  networkScan: (body) => j('/api/network/scan', { method: 'POST', body }),
};

export function connectWS(onMessage) {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  let ws;
  const open = () => {
    ws = new WebSocket(`${proto}//${location.host}/crossbench/ws`);
    ws.onmessage = (e) => { try { onMessage(JSON.parse(e.data)); } catch { /* ignore */ } };
    ws.onclose = () => setTimeout(open, 2000);
  };
  open();
  return {
    send: (msg) => { if (ws && ws.readyState === 1) ws.send(JSON.stringify(msg)); },
  };
}
