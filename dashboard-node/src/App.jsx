import React, { useEffect, useMemo, useState } from 'react';

const API_URL = import.meta.env.REACT_APP_API_URL || 'http://localhost:8080';

export default function App() {
  const [alerts, setAlerts] = useState([]);
  const [lastUpdate, setLastUpdate] = useState('');

  useEffect(() => {
    let mounted = true;

    async function fetchAlerts() {
      try {
        const res = await fetch(`${API_URL}/api/alerts`);
        const data = await res.json();
        if (!mounted) return;
        setAlerts(Array.isArray(data) ? data : []);
        setLastUpdate(new Date().toLocaleTimeString());
      } catch {
        if (!mounted) return;
        setAlerts([]);
      }
    }

    fetchAlerts();
    const timer = setInterval(fetchAlerts, 2000);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, []);

  const counts = useMemo(() => {
    return alerts.reduce(
      (acc, a) => {
        acc.total += 1;
        acc[a.severity] = (acc[a.severity] || 0) + 1;
        return acc;
      },
      { total: 0, high: 0, medium: 0, low: 0 }
    );
  }, [alerts]);

  return (
    <main className="layout">
      <section className="hero">
        <h1>IDS NetStrikerJS</h1>
        <p>Monitoreo activo para auditorias y bug bounty con pipeline multi-lenguaje.</p>
      </section>

      <section className="stats">
        <Metric title="Total alertas" value={counts.total} />
        <Metric title="Alta severidad" value={counts.high} />
        <Metric title="Media severidad" value={counts.medium} />
        <Metric title="Ultima actualizacion" value={lastUpdate || '-'} />
      </section>

      <section className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Tiempo</th>
              <th>Severidad</th>
              <th>Sensor IP</th>
              <th>Origen</th>
              <th>Pais</th>
              <th>Ciudad</th>
              <th>ASN</th>
              <th>Destino</th>
              <th>Protocolo</th>
              <th>Score</th>
            </tr>
          </thead>
          <tbody>
            {alerts.slice().reverse().map((a, idx) => (
              <tr key={`${a.alert_ts}-${idx}`}>
                <td>{a.alert_ts}</td>
                <td>{a.severity}</td>
                <td>{a.sensor_ip || '-'}</td>
                <td>{a.src_ip}</td>
                <td>{a.src_country || '-'}</td>
                <td>{a.src_city || '-'}</td>
                <td>{a.src_asn || '-'}</td>
                <td>{a.dst_ip}</td>
                <td>{a.protocol}</td>
                <td>{a.anomaly_score?.toFixed?.(2) ?? a.anomaly_score}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </main>
  );
}

function Metric({ title, value }) {
  return (
    <article className="metric">
      <p>{title}</p>
      <h2>{value}</h2>
    </article>
  );
}
