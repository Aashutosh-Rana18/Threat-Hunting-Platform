import { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { api, type Rule } from '../lib/api';

export function AttackCoverage() {
  const admin = useAuth().user?.role === 'ADMIN';
  const [rules, setRules] = useState<Rule[]>([]);
  const [notice, setNotice] = useState('');
  const [gaps, setGaps] = useState<any>(null);

  useEffect(() => {
    api.rules().then(setRules);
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
          <h2 className="mb-3 text-sm font-medium text-threat-medium">Weak Coverage</h2>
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

      <section className="rounded-lg border border-hairline bg-panel p-4 space-y-3">
        <h2 className="text-sm font-medium">Detection rules</h2>
        <p className="text-xs text-signal" role="status">{notice}</p>
        {rules.map(r => <form key={r.rule_id} className="flex flex-wrap items-center gap-3 border-t border-hairline pt-3 text-xs"
          onSubmit={async e => {
            e.preventDefault();
            const data = new FormData(e.currentTarget);
            try {
              await api.saveRule({...r, enabled: data.has('enabled'), severity: String(data.get('severity')),
                threshold: r.threshold ? Number(data.get('threshold')) : null,
                window_seconds: r.window_seconds ? Number(data.get('window')) : null});
              setGaps(await api.detectionGaps(30));
              setNotice('Saved ' + r.rule_name);
            } catch (err) { setNotice(String(err)); }
          }}>
          <div className="flex-1"><b>{r.rule_name}</b><div className="text-muted">{r.attack_tactic} / {r.attack_technique_id}</div></div>
          {r.threshold && <label>Threshold <input disabled={!admin} type="number" min="2" name="threshold" className="w-20 bg-panel-raised p-1" defaultValue={r.threshold}/></label>}
          {r.window_seconds && <label>Seconds <input disabled={!admin} type="number" min="2" name="window" className="w-20 bg-panel-raised p-1" defaultValue={r.window_seconds}/></label>}
          <select disabled={!admin} name="severity" className="bg-panel-raised p-1" defaultValue={r.severity}>
            {['LOW','MEDIUM','HIGH','CRITICAL'].map(s => <option key={s}>{s}</option>)}
          </select>
          <label><input disabled={!admin} type="checkbox" name="enabled" defaultChecked={r.enabled}/> Enabled</label>
          {admin && <button className="rounded bg-signal text-black px-3 py-1">Save</button>}
        </form>)}
      </section>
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
