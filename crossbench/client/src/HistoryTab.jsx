import React, { useEffect, useMemo, useState } from 'react';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer,
} from 'recharts';
import { api } from './api.js';

export default function HistoryTab({ hosts }) {
  const [names, setNames] = useState([]);
  const [metric, setMetric] = useState('');
  const [hostId, setHostId] = useState('0');
  const [data, setData] = useState([]);
  const [runs, setRuns] = useState([]);
  const [err, setErr] = useState('');

  useEffect(() => {
    api.metricNames().then((n) => {
      setNames(n);
      if (n.length && !metric) setMetric(n[0].name);
    }).catch(console.error);
  }, []);

  useEffect(() => {
    api.runs(100).then(setRuns).catch(console.error);
  }, []);

  useEffect(() => {
    if (!metric) return;
    api.history(metric, hostId).then(setData).catch((e) => setErr(e.message));
  }, [metric, hostId]);

  const { chartData, hostKeys } = useMemo(() => {
    if (hostId !== '0') {
      return {
        chartData: data.map((d) => ({ t: d.t, value: Number(d.value.toFixed(3)) })),
        hostKeys: [metric],
      };
    }
    // pivot: one row per timestamp, one column per host
    const byT = new Map();
    const keys = new Set();
    for (const d of data) {
      const row = byT.get(d.t) || { t: d.t };
      row[d.host_name] = Number(d.value.toFixed(3));
      byT.set(d.t, row);
      keys.add(d.host_name);
    }
    return { chartData: [...byT.values()], hostKeys: [...keys] };
  }, [data, hostId, metric]);
  const unit = data[0]?.unit || '';
  const COLORS = ['#4f9cff', '#67e8f9', '#f97316', '#a3e635', '#e879f9', '#facc15', '#fb7185', '#38bdf8'];

  return (
    <div className="grid-2col">
      <section className="card wide">
        <h2>Trend over time</h2>
        <div className="form-row">
          <label>Metric</label>
          <select value={metric} onChange={(e) => setMetric(e.target.value)}>
            {names.map((n) => <option key={n.name} value={n.name}>{n.name} {n.unit ? `(${n.unit})` : ''}</option>)}
          </select>
          <label>System</label>
          <select value={hostId} onChange={(e) => setHostId(e.target.value)}>
            <option value="0">— All systems —</option>
            {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
          </select>
        </div>
        {err && <div className="error">{err}</div>}
        {chartData.length ? (
          <ResponsiveContainer width="100%" height={320}>
            <LineChart data={chartData} margin={{ top: 8, right: 16, bottom: 8, left: 8 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#2a3342" />
              <XAxis dataKey="t" stroke="#8b98ab" fontSize={11} minTickGap={60} />
              <YAxis stroke="#8b98ab" fontSize={11} width={60}
                domain={['auto', 'auto']} label={{ value: unit, position: 'insideTopLeft', fill: '#8b98ab' }} />
              <Tooltip contentStyle={{ background: '#141a24', border: '1px solid #2a3342' }} />
              <Legend />
              {hostId === '0'
                ? hostKeys.map((h, i) => (
                    <Line key={h} type="monotone" dataKey={h} stroke={COLORS[i % COLORS.length]}
                      strokeWidth={2} dot={{ r: 3 }} connectNulls />
                  ))
                : <Line type="monotone" dataKey="value" name={metric} stroke="#4f9cff" strokeWidth={2} dot={{ r: 3 }} />}
            </LineChart>
          </ResponsiveContainer>
        ) : (
          <div className="muted">No data yet — run some benchmarks first. Each benchmark result is stored forever.</div>
        )}
      </section>

      <section className="card">
        <h2>Recent runs</h2>
        <table className="tbl">
          <thead>
            <tr><th>When (UTC)</th><th>System</th><th>Type</th><th>Status</th><th>Results</th></tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr key={r.id}>
                <td className="muted">{r.started_at || '—'}</td>
                <td>{r.host_name}</td>
                <td><span className={`tag tag-${r.bench_type}`}>{r.bench_type}</span></td>
                <td><span className={`status s-${r.status}`}>{r.status}</span></td>
                <td className="metrics-cell">
                  {(r.metrics || []).slice(0, 3).map((m, i) => (
                    <div key={i}>{m.name.split('.').slice(1).join(' ')} <b>{m.value.toFixed(1)} {m.unit}</b></div>
                  ))}
                  {r.error ? <div className="error">{r.error}</div> : null}
                </td>
              </tr>
            ))}
            {!runs.length && <tr><td colSpan="5" className="muted">No runs yet.</td></tr>}
          </tbody>
        </table>
      </section>
    </div>
  );
}
