import { useEffect, useState } from 'react';
import { api } from '../lib/api';

export function AttackCoverage() {
  const [gaps, setGaps] = useState<any>(null);

  useEffect(() => {
    api.detectionGaps(30).then(setGaps);
  }, []);

  if (!gaps) return <div className="text-sm text-muted">Loading…</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-ink">Detection Gap Analyzer</h1>
        <p className="text-sm text-muted">
          Observed ATT&amp;CK techniques (last {gaps.window_days} days) vs. actual detection rule coverage — live query, not a mockup.
        </p>
      </div>

      <div className="grid grid-cols-4 gap-3">
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <div className="text-xs font-mono tracking-wide text-muted">ENABLED RULES</div>
          <div className="mt-1 font-mono text-2xl text-ink">{gaps.total_enabled_rules}</div>
        </div>
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <div className="text-xs font-mono tracking-wide text-muted">TECHNIQUES OBSERVED</div>
          <div className="mt-1 font-mono text-2xl text-ink">{gaps.total_techniques_observed}</div>
        </div>
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <div className="text-xs font-mono tracking-wide text-signal">DETECTED</div>
          <div className="mt-1 font-mono text-2xl text-signal">{gaps.detected.length}</div>
        </div>
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <div className="text-xs font-mono tracking-wide text-threat-critical">NO COVERAGE</div>
          <div className="mt-1 font-mono text-2xl text-threat-critical">{gaps.no_coverage.length}</div>
        </div>
      </div>

      <div className="grid grid-cols-3 gap-4">
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <h2 className="mb-3 text-sm font-medium text-signal">Detected</h2>
          <div className="space-y-2">
            {gaps.detected.map((g: any) => (
              <div key={g.technique} className="flex justify-between text-xs">
                <span className="font-mono text-ink">{g.technique}</span>
                <span className="text-muted">{g.observed_count} events</span>
              </div>
            ))}
            {gaps.detected.length === 0 && <p className="text-xs text-muted">None yet.</p>}
          </div>
        </div>

        <div className="rounded-lg border border-hairline bg-panel p-4">
          <h2 className="mb-3 text-sm font-medium text-threat-suspicious">Weak Coverage</h2>
          <div className="space-y-2">
            {gaps.weak_coverage.map((g: any) => (
              <div key={g.technique} className="text-xs">
                <div className="flex justify-between"><span className="font-mono text-ink">{g.technique}</span><span className="text-muted">{g.observed_count}</span></div>
                <div className="text-muted">{g.reason}</div>
              </div>
            ))}
            {gaps.weak_coverage.length === 0 && <p className="text-xs text-muted">None.</p>}
          </div>
        </div>

        <div className="rounded-lg border border-hairline bg-panel p-4">
          <h2 className="mb-3 text-sm font-medium text-threat-critical">No Coverage</h2>
          <div className="space-y-2">
            {gaps.no_coverage.map((g: any) => (
              <div key={g.technique} className="flex justify-between text-xs">
                <span className="font-mono text-ink">{g.technique}</span>
                <span className="text-muted">{g.observed_count} events</span>
              </div>
            ))}
            {gaps.no_coverage.length === 0 && <p className="text-xs text-muted">None — full coverage of observed techniques.</p>}
          </div>
        </div>
      </div>

      {gaps.dormant_rules.length > 0 && (
        <div className="rounded-lg border border-hairline bg-panel p-4">
          <h2 className="mb-3 text-sm font-medium text-ink">Dormant Rules (enabled, never fired in window)</h2>
          <div className="space-y-1">
            {gaps.dormant_rules.map((r: any) => (
              <div key={r.rule_id} className="flex justify-between text-xs">
                <span className="font-mono text-ink">{r.rule_id}</span>
                <span className="text-muted">{r.rule_name} · {r.attack_technique_id}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
