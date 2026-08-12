import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, openLiveSocket } from '../lib/api';
import type { LeadSummary } from '../lib/types';
import { ClassificationBadge } from '../components/ThreatScore';

const STATUS_TABS = ['ALL', 'NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'ESCALATED', 'CLOSED'];

export function Investigations() {
  const [leads, setLeads] = useState<LeadSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState('ALL');

  const [priority, setPriority] = useState('');
  const [host, setHost] = useState('');
  const [technique, setTechnique] = useState('');
  const [hours, setHours] = useState(0);
  const [page, setPage] = useState(0);
  const [error, setError] = useState(false);
  const filtered = leads.slice(0, 50);
  useEffect(() => setPage(0), [hours, host, priority, statusFilter, technique]);
  useEffect(() => {
    let active = true;
    let serial = 0;
    const load = async () => {
      const current = ++serial;
      const params = new URLSearchParams({ limit: '51', offset: String(50 * page), search: host, priority, technique });
      if (hours) params.set('after', new Date(Date.now()-3600000*hours).toISOString());
      if (statusFilter !== 'ALL') params.set('status', statusFilter);
      try {
        const res = await api.searchLeads(params);
        if (active && current === serial) { setLeads(res); setError(false); }
      } catch { if (active && current === serial) setError(true); }
    };
    const t = setTimeout(load, 180);
    const ws = openLiveSocket('leads');
    ws.onmessage = load;
    return () => { active = false; clearTimeout(t); ws.close(); };
  }, [hours, host, priority, statusFilter, technique, page]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-semibold text-ink">Investigations</h1>
        <p className="text-sm text-muted">Most recent activity first. Related alerts appear under one incident.</p>
      </div>

      <div className="flex flex-wrap gap-1 border-b border-hairline">
        {STATUS_TABS.map((s) => (
          <button
            key={s}
            onClick={() => setStatusFilter(s)}
            className={`px-3 py-2 text-xs font-mono tracking-wide ${
              statusFilter === s
                ? 'border-b-2 border-signal text-signal'
                : 'text-muted hover:text-ink'
            }`}
          >
            {s}
          </button>
        ))}
      </div>

      <div className="flex flex-wrap gap-2 text-xs [&>*]:rounded [&>*]:bg-panel-raised [&>*]:p-2">
        <select aria-label="Time range" value={hours} onChange={e => setHours(Number(e.target.value))}>
          <option value={0}>All time</option><option value={1}>Last hour</option><option value={24}>24 hours</option><option value={168}>7 days</option>
        </select>
        <select aria-label="Severity" value={priority} onChange={e => setPriority(e.target.value)}>
          <option value="">All severities</option>
          {['LOW','MEDIUM','HIGH','CRITICAL'].map(p => <option key={p}>{p}</option>)}
        </select>
        <input aria-label="Host" placeholder="Host, user, IP, hash, process" value={host} onChange={e => setHost(e.target.value)}/>
        <input aria-label="Technique" placeholder="Technique or tactic" value={technique} onChange={e => setTechnique(e.target.value)}/>
      </div>
      {error && <p role="alert">Connection interrupted. Waiting for the server.</p>}
      <div className="flex items-center gap-3 text-sm">
        <button className="text-signal disabled:text-muted" disabled={!page} onClick={() => setPage(p => p-1)}>Previous</button>
        Page {page+1}
        <button className="text-signal disabled:text-muted" disabled={leads.length <= 50} onClick={() => setPage(p => p+1)}>Next</button>
      </div>
      <div className="overflow-x-auto rounded-lg border border-hairline bg-panel">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-hairline text-left text-[11px] font-mono tracking-wide text-muted">
              <th className="px-4 py-2 font-normal">PRIORITY</th>
              <th className="px-4 py-2 font-normal">LEAD</th>
              <th className="px-4 py-2 font-normal">SCORE</th>
              <th className="px-4 py-2 font-normal">HOSTS</th>
              <th className="px-4 py-2 font-normal">ATT&amp;CK</th>
              <th className="px-4 py-2 font-normal">EVIDENCE</th>
              <th className="px-4 py-2 font-normal">STATUS</th>
              <th className="px-4 py-2 font-normal">LAST SEEN</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-sm text-muted">
                  No investigations match these filters.
                </td>
              </tr>
            )}
            {filtered.map((l) => (
              <tr key={l.id} className="border-b border-hairline/50 hover:bg-panel-raised">
                <td className="px-4 py-2"><ClassificationBadge classification={l.priority} /></td>
                <td className="px-4 py-2">
                  <Link to={`/investigations/${l.id}`} className="text-ink hover:text-signal">
                    {l.title}
                  </Link>
                </td>
                <td className="px-4 py-2 font-mono text-xs text-ink">{l.threat_score.toFixed(1)}</td>
                <td className="px-4 py-2 font-mono text-xs text-muted">{l.affected_hosts.join(', ') || '—'}</td>
                <td className="px-4 py-2 font-mono text-xs text-muted">{l.mappings.map(m => [m.tactic, m.id, m.name].join(' / ')).join(', ') || '—'}</td>
                <td className="px-4 py-2 text-xs text-ink">{l.evidence_count}</td>
                <td className="px-4 py-2 text-xs text-muted">{l.status}</td>
                <td className="px-4 py-2 font-mono text-xs text-muted">
                  {l.last_seen ? new Date(l.last_seen).toLocaleString() : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
