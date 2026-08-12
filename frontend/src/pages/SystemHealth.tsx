import { useEffect, useState, useCallback } from 'react';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import type { PipelineHealth } from '../lib/types';

export function SystemHealthPage() {
  const admin = useAuth().user?.role === 'ADMIN';
  const [health, setHealth] = useState<PipelineHealth | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setHealth(await api.pipelineHealth());
  }, []);

  useEffect(() => {
    load();
    const interval = setInterval(load, 5000);
    return () => clearInterval(interval);
  }, [load]);

  const handleToggle = async (collectorId: string, nextEnabled: boolean) => {
    setTogglingId(collectorId);
    try {
      await api.toggleCollector(collectorId, nextEnabled);
      await load();
    } finally {
      setTogglingId(null);
    }
  };

  if (!health) return <div className="text-sm text-muted">Loading…</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-ink">System Health</h1>
        <p className="text-sm text-muted">Real pipeline metrics. Nothing here is simulated.</p>
      </div>

      <div className="grid grid-cols-4 gap-3">
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <div className="text-xs font-mono tracking-wide text-muted">REDIS</div>
          <div className={`mt-1 font-mono text-sm font-semibold ${health.redis_connected ? 'text-signal' : 'text-threat-critical'}`}>
            {health.redis_connected ? 'CONNECTED' : 'DISCONNECTED'}
          </div>
        </div>
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <div className="text-xs font-mono tracking-wide text-muted">STREAM LENGTH</div>
          <div className="mt-1 font-mono text-sm font-semibold text-ink">{health.stream_length}</div>
        </div>
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <div className="text-xs font-mono tracking-wide text-muted">PENDING MESSAGES</div>
          <div className="mt-1 font-mono text-sm font-semibold text-ink">{health.pending_messages}</div>
        </div>
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <div className="text-xs font-mono tracking-wide text-muted">DEAD-LETTER EVENTS</div>
          <div className={`mt-1 font-mono text-sm font-semibold ${health.dead_letter_events > 0 ? 'text-threat-medium' : 'text-ink'}`}>
            {health.dead_letter_events}
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-hairline bg-panel">
        <div className="border-b border-hairline px-4 py-3">
          <h2 className="text-sm font-medium text-ink">Collector Status</h2>
        </div>
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-hairline text-left text-[11px] font-mono tracking-wide text-muted">
              <th className="px-4 py-2 font-normal">COLLECTOR</th>
              <th className="px-4 py-2 font-normal">STATUS</th>
              <th className="px-4 py-2 font-normal">ENGINE</th>
              <th className="px-4 py-2 font-normal">LAST EVENT</th>
              <th className="px-4 py-2 font-normal">ERROR</th>
            </tr>
          </thead>
          <tbody>
            {health.collectors.length === 0 && (
              <tr><td colSpan={5} className="px-4 py-8 text-center text-sm text-muted">No collectors have reported in yet.</td></tr>
            )}
            {health.collectors.map((c) => (
              <tr key={c.id} className="border-b border-hairline/50">
                <td className="px-4 py-2 font-mono text-xs text-ink">{c.id}</td>
                <td className={`px-4 py-2 font-mono text-xs ${c.status === 'CONNECTED' ? 'text-signal' : 'text-threat-critical'}`}>{c.status}</td>
                <td className="px-4 py-2">
                  <button
                    onClick={() => handleToggle(c.id, !c.enabled)}
                    disabled={!admin || togglingId === c.id}
                    className={`rounded-md border px-3 py-1 font-mono text-xs font-medium transition-colors disabled:opacity-50 ${
                      c.enabled
                        ? 'border-threat-critical/40 text-threat-critical hover:bg-threat-critical/10'
                        : 'border-signal/40 text-signal hover:bg-signal/10'
                    }`}
                    title={c.enabled ? 'Pause this collector remotely' : 'Resume this collector remotely'}
                  >
                    {togglingId === c.id ? '…' : c.enabled ? 'Stop' : 'Start'}
                  </button>
                </td>
                <td className="px-4 py-2 font-mono text-xs text-muted">{c.last_event_at ? new Date(c.last_event_at).toLocaleString() : '—'}</td>
                <td className="px-4 py-2 text-xs text-threat-critical">{c.error || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
