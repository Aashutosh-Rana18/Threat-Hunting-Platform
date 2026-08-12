import { useEffect, useState } from 'react';
import { api } from '../lib/api';

export function Analytics() {
  const [flows, setFlows] = useState<Awaited<ReturnType<typeof api.flows>>>();
  useEffect(() => {
    const load = () => api.flows().then(setFlows).catch(() => setFlows(undefined));
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);
  const [hostId, setHostId] = useState('');
  const [anomaly, setAnomaly] = useState<any>(null);
  const [drift, setDrift] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  async function lookup() {
    if (!hostId.trim()) return;
    setLoading(true);
    try {
      const [a, d] = await Promise.all([
        api.anomalyScore(hostId.trim()),
        api.baselineDrift(hostId.trim()),
      ]);
      setAnomaly(a);
      setDrift(d);
    } finally {
      setLoading(false);
    }
  }

  async function takeSnapshot() {
    if (!hostId.trim()) return;
    await api.snapshotBaseline(hostId.trim());
    lookup();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-ink">Analytics</h1>
        <p className="text-sm text-muted">
          ML anomaly scoring (Isolation Forest) and baseline drift detection — both run live against stored telemetry.
        </p>
      </div>

      <section className="rounded-lg border border-hairline bg-panel p-4">
        <h2 className="text-sm font-semibold text-ink">Flow risk / {flows?.status ?? 'Checking model...'}</h2>
        <div className="my-3 rounded-md border border-amber-400/30 bg-amber-400/5 px-3 py-2 text-xs text-ink">
          <strong className="text-amber-400">Experimental ML</strong>
          <p className="mt-1">Flow scores are for review only. They cannot raise alert priority or trigger a response.</p>
          {flows?.threshold != null && <p className="mt-1 text-muted">Review threshold {flows.threshold} / 100 · Latest 20 flows</p>}
        </div>
        {flows?.drift && <p className="mb-3 text-xs text-muted">Score drift · {flows.drift.state}
          {flows.drift.psi != null ? ' · PSI ' + flows.drift.psi + ' across two 200-flow windows' :
            flows.drift.samples != null ? ' · ' + flows.drift.samples + ' of 400 scores' : ''}
        </p>}
        {flows?.flows.map((f, i) => <div key={i} className="flex justify-between text-xs font-mono py-1">
          <time>{new Date(f.time).toLocaleString()}</time><span>{f.host}</span>
          <span className={f.flagged ? 'text-threat-high' : 'text-muted'}>{f.score == null ? 'Unscored' : f.score.toFixed(1)} {f.flagged && 'REVIEW'}</span>
        </div>)}
      </section>
      <div className="flex gap-2">
        <input
          value={hostId}
          onChange={(e) => setHostId(e.target.value)}
          placeholder="Host token (e.g. HOST_54FB169324CE)"
          className="w-96 rounded border border-hairline bg-panel px-3 py-2 text-sm text-ink outline-none focus:border-signal"
          onKeyDown={(e) => e.key === 'Enter' && lookup()}
        />
        <button onClick={lookup} disabled={loading} className="rounded bg-signal/15 px-4 py-2 text-xs font-mono text-signal ring-1 ring-signal/30 hover:bg-signal/25 disabled:opacity-50">
          {loading ? 'Scoring…' : 'Analyze Host'}
        </button>
        <button onClick={takeSnapshot} className="rounded border border-hairline px-4 py-2 text-xs font-mono text-muted hover:bg-panel-raised">
          Snapshot Baseline
        </button>
      </div>

      {anomaly && (
        <div className="rounded-lg border border-hairline bg-panel p-5">
          <h2 className="mb-3 text-sm font-medium text-ink">ML Anomaly Score</h2>
          {anomaly.status === 'INSUFFICIENT_DATA' ? (
            <p className="text-sm text-threat-medium">{anomaly.explanation?.[0]}</p>
          ) : (
            <>
              <div className="mb-3 flex items-center gap-4">
                <span className="font-mono text-3xl font-bold text-ink">{anomaly.anomaly_score}</span>
                <span className="text-xs text-muted">
                  model {anomaly.model_version} · population {anomaly.population_size} hosts
                </span>
              </div>
              {(anomaly.explanation || []).map((e: string, i: number) => (
                <div key={i} className="text-sm text-muted">→ {e}</div>
              ))}
            </>
          )}
        </div>
      )}

      {drift && (
        <div className="rounded-lg border border-hairline bg-panel p-5">
          <h2 className="mb-3 text-sm font-medium text-ink">Baseline Drift</h2>
          <div className="grid grid-cols-3 gap-4">
            {drift.metrics.map((m: any) => (
              <div key={m.metric} className="rounded bg-panel-raised p-3">
                <div className="text-xs font-mono tracking-wide text-muted">{m.metric.toUpperCase()}</div>
                {m.trend === 'NO_BASELINE' ? (
                  <div className="mt-1 text-xs text-dim">No baseline snapshot yet — click "Snapshot Baseline" to establish one.</div>
                ) : (
                  <>
                    <div className="mt-1 flex items-baseline gap-2">
                      <span className="font-mono text-lg text-ink">{m.current_value}</span>
                      <span className="text-xs text-muted">vs baseline {m.previous_baseline}</span>
                    </div>
                    <div className={`text-xs font-mono ${m.drift_detected ? 'text-threat-critical' : 'text-muted'}`}>
                      {m.trend} {m.deviation_pct > 0 ? '+' : ''}{m.deviation_pct}%
                      {m.drift_detected && ' · DRIFT DETECTED'}
                    </div>
                  </>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
