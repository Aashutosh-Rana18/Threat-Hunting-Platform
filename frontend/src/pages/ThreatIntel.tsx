import { useEffect, useState } from 'react';
import { api } from '../lib/api';

export function ThreatIntel() {
  const [data, setData] = useState<any>(null);

  useEffect(() => {
    api.threatIntel().then(setData);
  }, []);

  if (!data) return <div className="text-sm text-muted">Loading…</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-ink">Threat Intelligence</h1>
        <p className="text-sm text-muted">Connector status is never faked — NOT_CONFIGURED means no API key is set.</p>
      </div>

      <div className="grid grid-cols-4 gap-3">
        {Object.entries(data.connector_status).map(([name, status]) => (
          <div key={name} className="rounded-lg border border-hairline bg-panel p-4">
            <div className="text-xs font-mono tracking-wide text-muted">{name.toUpperCase()}</div>
            <div className={`mt-1 font-mono text-sm font-semibold ${
              status === 'CONNECTED' ? 'text-signal' : status === 'ERROR' ? 'text-threat-critical' : 'text-dim'
            }`}>
              {String(status)}
            </div>
          </div>
        ))}
      </div>

      <div className="overflow-hidden rounded-lg border border-hairline bg-panel">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-hairline text-left text-[11px] font-mono tracking-wide text-muted">
              <th className="px-4 py-2 font-normal">INDICATOR</th>
              <th className="px-4 py-2 font-normal">TYPE</th>
              <th className="px-4 py-2 font-normal">SOURCE</th>
              <th className="px-4 py-2 font-normal">CONFIDENCE</th>
              <th className="px-4 py-2 font-normal">LAST SEEN</th>
            </tr>
          </thead>
          <tbody>
            {data.indicators.length === 0 && (
              <tr><td colSpan={5} className="px-4 py-8 text-center text-sm text-muted">No indicators stored yet.</td></tr>
            )}
            {data.indicators.map((i: any) => (
              <tr key={i.id} className="border-b border-hairline/50 hover:bg-panel-raised">
                <td className="px-4 py-2 font-mono text-xs text-ink">{i.indicator}</td>
                <td className="px-4 py-2 font-mono text-xs text-muted">{i.type}</td>
                <td className="px-4 py-2 text-xs text-muted">{i.source}</td>
                <td className="px-4 py-2 font-mono text-xs text-ink">{(i.confidence * 100).toFixed(0)}%</td>
                <td className="px-4 py-2 font-mono text-xs text-muted">{new Date(i.last_seen).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
