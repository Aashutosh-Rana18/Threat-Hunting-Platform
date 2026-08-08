import { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { api } from '../lib/api';

const PARAM_LABELS: Record<string, string> = {
  user_id_token: 'User token (e.g. USER_57D8F7AEF45B)',
  process_name: 'Process name (e.g. powershell.exe)',
  host_id: 'Host token (e.g. HOST_54FB169324CE)',
};

export function Hunting() {
  const [templates, setTemplates] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [windowHours, setWindowHours] = useState(72);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    api.huntTemplates()
      .then((r: any) => setTemplates(r.templates))
      .catch((e: any) => setLoadError(e?.message || 'Failed to load hunt templates'));
  }, []);

  const selected = templates.find((t) => t.id === selectedId);
  const requiredParams: string[] = selected?.required_params || [];
  const allParamsFilled = requiredParams.length > 0 && requiredParams.every((p) => paramValues[p]?.trim());

  async function runQuery() {
    if (!selectedId || !allParamsFilled) return;
    setLoading(true);
    setError(null);
    try {
      const params = Object.fromEntries(requiredParams.map((p) => [p, paramValues[p]]));
      const res = await api.runHunt(selectedId, params, windowHours);
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Hunt query failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-ink">Hunt Hypothesis Workspace</h1>
        <p className="text-sm text-muted">
          Structured, pre-validated hunt templates — no free-form queries reach the database directly.
        </p>
      </div>

      {loadError && (
        <div className="rounded border border-threat-critical/30 bg-threat-critical/10 px-4 py-3 text-sm text-threat-critical">
          {loadError} — your account may lack the THREAT_HUNTER/ADMIN role required for hunting features.
        </div>
      )}

      <div className="grid grid-cols-2 gap-3">
        {templates.map((t) => (
          <button
            key={t.id}
            onClick={() => { setSelectedId(t.id); setResult(null); setParamValues({}); }}
            className={`rounded-lg border p-4 text-left ${
              selectedId === t.id ? 'border-signal bg-signal/5' : 'border-hairline bg-panel hover:bg-panel-raised'
            }`}
          >
            <div className="font-mono text-xs text-signal">{t.id}</div>
            <div className="mt-1 text-sm text-ink">{t.label}</div>
          </button>
        ))}
      </div>

      {selected && (
        <div className="rounded-lg border border-hairline bg-panel p-5">
          <div className="flex items-end gap-3">
            {requiredParams.map((p) => (
              <div className="flex-1" key={p}>
                <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">
                  {PARAM_LABELS[p] || p}
                </label>
                <input
                  value={paramValues[p] || ''}
                  onChange={(e) => setParamValues((prev) => ({ ...prev, [p]: e.target.value }))}
                  className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                />
              </div>
            ))}
            <div className="w-32">
              <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">WINDOW (hrs)</label>
              <input
                type="number" value={windowHours} onChange={(e) => setWindowHours(Number(e.target.value))}
                className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
              />
            </div>
            <button
              onClick={runQuery}
              disabled={loading || !allParamsFilled}
              className="flex items-center gap-2 rounded bg-signal/15 px-4 py-2 text-xs font-mono text-signal ring-1 ring-signal/30 hover:bg-signal/25 disabled:opacity-50"
            >
              <Search size={13} /> {loading ? 'Running…' : 'Run Hunt'}
            </button>
          </div>
        </div>
      )}

      {error && <div className="rounded border border-threat-critical/30 bg-threat-critical/10 px-4 py-3 text-sm text-threat-critical">{error}</div>}

      {result && (
        <div className="rounded-lg border border-hairline bg-panel p-5">
          <div className="mb-4 flex items-center gap-3">
            <span className="font-mono text-2xl font-bold text-ink">{(result.confidence * 100).toFixed(0)}%</span>
            <span className="text-xs text-muted">confidence · {result.window_hours}h window</span>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <div className="mb-2 text-xs font-mono tracking-wide text-signal">EVIDENCE FOUND</div>
              <ul className="space-y-1 text-sm text-ink">
                {result.evidence_found.length === 0 && <li className="text-muted">None</li>}
                {result.evidence_found.map((e: string, i: number) => <li key={i}>→ {e}</li>)}
              </ul>
            </div>
            <div>
              <div className="mb-2 text-xs font-mono tracking-wide text-muted">EVIDENCE MISSING</div>
              <ul className="space-y-1 text-sm text-muted">
                {result.evidence_missing.map((e: string, i: number) => <li key={i}>→ {e}</li>)}
              </ul>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-3 gap-4 border-t border-hairline pt-4 text-xs">
            <div><span className="text-muted">Hosts: </span><span className="font-mono text-ink">{result.related_hosts?.join(', ') || '—'}</span></div>
            <div><span className="text-muted">Users: </span><span className="font-mono text-ink">{result.related_users?.join(', ') || '—'}</span></div>
            <div><span className="text-muted">Processes: </span><span className="font-mono text-ink">{result.related_processes?.join(', ') || '—'}</span></div>
          </div>

          <div className="mt-4 rounded bg-panel-raised p-3 text-sm text-ink">
            <span className="text-muted">Suggested next step: </span>{result.suggested_next_investigation}
          </div>
        </div>
      )}
    </div>
  );
}
