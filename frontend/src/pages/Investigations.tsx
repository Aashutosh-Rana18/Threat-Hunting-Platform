import { useEffect, useState, useCallback } from 'react';
import { Link } from 'react-router-dom';
import { api, openLiveSocket } from '../lib/api';
import type { LeadSummary } from '../lib/types';
import { ClassificationBadge } from '../components/ThreatScore';

const STATUS_TABS = ['ALL', 'NEW', 'TRIAGED', 'INVESTIGATING', 'ESCALATED', 'CLOSED'];

export function Investigations() {
  const [leads, setLeads] = useState<LeadSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState('ALL');

  const load = useCallback(async () => {
    const res = await api.leads(statusFilter === 'ALL' ? undefined : statusFilter);
    setLeads(res);
  }, [statusFilter]);

  useEffect(() => {
    load();
    const ws = openLiveSocket('leads');
    ws.onmessage = () => load();
    return () => ws.close();
  }, [load]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-semibold text-ink">Investigations</h1>
        <p className="text-sm text-muted">Prioritized queue, ordered by threat score.</p>
      </div>

      <div className="flex gap-1 border-b border-hairline">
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

      <div className="overflow-hidden rounded-lg border border-hairline bg-panel">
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
            {leads.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-sm text-muted">
                  No investigation leads yet.
                </td>
              </tr>
            )}
            {leads.map((l) => (
              <tr key={l.id} className="border-b border-hairline/50 hover:bg-panel-raised">
                <td className="px-4 py-2"><ClassificationBadge classification={l.priority} /></td>
                <td className="px-4 py-2">
                  <Link to={`/investigations/${l.id}`} className="text-ink hover:text-signal">
                    {l.title}
                  </Link>
                </td>
                <td className="px-4 py-2 font-mono text-xs text-ink">{l.threat_score.toFixed(1)}</td>
                <td className="px-4 py-2 font-mono text-xs text-muted">{l.affected_hosts.join(', ') || '—'}</td>
                <td className="px-4 py-2 font-mono text-xs text-muted">{l.attack_techniques.join(', ') || '—'}</td>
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
