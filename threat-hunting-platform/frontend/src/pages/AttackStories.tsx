import { useEffect, useState } from 'react';
import { api } from '../lib/api';
import { ClassificationBadge } from '../components/ThreatScore';
import { scoreToClassification } from '../lib/classification';

export function AttackStories() {
  const [stories, setStories] = useState<any[]>([]);

  useEffect(() => {
    api.attackStories().then((s: any) => setStories(s));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-semibold text-ink">Attack Stories</h1>
        <p className="text-sm text-muted">Chronological reconstructions of correlated suspicious activity.</p>
      </div>

      <div className="space-y-3">
        {stories.length === 0 && (
          <div className="rounded-lg border border-hairline bg-panel p-8 text-center text-sm text-muted">
            No attack stories yet — correlated behavior across at least 3 stages triggers one automatically.
          </div>
        )}
        {stories.map((s) => (
          <div key={s.id} className="rounded-lg border border-hairline bg-panel p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ClassificationBadge classification={scoreToClassification(s.threat_score)} />
                <span className="font-mono text-sm text-ink">{s.affected_entities?.join(', ')}</span>
              </div>
              <span className="font-mono text-xs text-muted">
                {s.start_time ? new Date(s.start_time).toLocaleString() : ''}
              </span>
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {(s.attack_techniques || []).map((t: string) => (
                <span key={t} className="rounded bg-panel-raised px-2 py-0.5 font-mono text-[11px] text-muted ring-1 ring-hairline">
                  {t}
                </span>
              ))}
            </div>
            <div className="mt-2 text-xs text-muted">confidence: {(s.confidence * 100).toFixed(0)}%</div>
          </div>
        ))}
      </div>
    </div>
  );
}
