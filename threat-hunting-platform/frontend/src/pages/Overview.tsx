import { useEffect, useState, useCallback } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity, ShieldAlert, Flame, Server, Users, Target, GitBranch, Gauge,
} from 'lucide-react';
import { api, openLiveSocket } from '../lib/api';
import type { DashboardSummary, EventRow } from '../lib/types';
import { ClassificationBadge } from '../components/ThreatScore';
import { scoreToClassification } from '../lib/classification';

function KpiCard({
  icon: Icon, label, value, accent,
}: { icon: React.ElementType; label: string; value: string | number; accent?: string }) {
  return (
    <div className="rounded-lg border border-hairline bg-panel p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs font-mono tracking-wide text-muted">{label}</span>
        <Icon size={14} className={accent || 'text-muted'} />
      </div>
      <div className="mt-2 font-mono text-2xl font-semibold text-ink">{value}</div>
    </div>
  );
}

export function Overview() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [recentEvents, setRecentEvents] = useState<EventRow[]>([]);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [s, e] = await Promise.all([api.dashboardSummary(), api.events(15)]);
      setSummary(s);
      setRecentEvents(e.items);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard');
    }
  }, []);

  useEffect(() => {
    refresh();
    const interval = setInterval(refresh, 1000);

    const ws = openLiveSocket('events');
    ws.onmessage = () => refresh();

    return () => {
      clearInterval(interval);
      ws.close();
    };
  }, [refresh]);

  if (error) {
    return (
      <div className="rounded-lg border border-threat-critical/30 bg-threat-critical/5 p-4 text-sm text-threat-critical">
        {error} — is the backend running at the configured API URL?
      </div>
    );
  }

  if (!summary) {
    return <div className="text-sm text-muted">Loading dashboard…</div>;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-ink">Overview</h1>
        <p className="text-sm text-muted">Real-time posture across all connected telemetry sources.</p>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-5">
        <KpiCard icon={Activity} label="EVENTS PROCESSED" value={summary.events_processed} />
        <KpiCard icon={Gauge} label="EVENTS/SEC" value={summary.events_per_second.toFixed(2)} />
        <KpiCard icon={ShieldAlert} label="ACTIVE LEADS" value={summary.active_investigation_leads} accent="text-threat-suspicious" />
        <KpiCard icon={Flame} label="CRITICAL LEADS" value={summary.critical_leads} accent="text-threat-critical" />
        <KpiCard icon={Server} label="HIGH-RISK HOSTS" value={summary.high_risk_hosts} />
        <KpiCard icon={Users} label="HIGH-RISK USERS" value={summary.high_risk_users} />
        <KpiCard icon={Target} label="IOC MATCHES" value={summary.ioc_matches} accent="text-threat-high" />
        <KpiCard icon={GitBranch} label="ATTACK STORIES" value={summary.active_attack_stories} />
        <KpiCard icon={Gauge} label="AVG THREAT SCORE" value={summary.average_threat_score.toFixed(1)} />
        <KpiCard icon={ShieldAlert} label="RULES TRIGGERED" value={summary.detection_rules_triggered} />
      </div>

      <div className="rounded-lg border border-hairline bg-panel">
        <div className="flex items-center justify-between border-b border-hairline px-4 py-3">
          <h2 className="text-sm font-medium text-ink">Recent Telemetry</h2>
          <Link to="/live" className="text-xs font-mono text-signal hover:underline">
            view live stream →
          </Link>
        </div>
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-hairline text-left text-[11px] font-mono tracking-wide text-muted">
              <th className="px-4 py-2 font-normal">TIME</th>
              <th className="px-4 py-2 font-normal">HOST</th>
              <th className="px-4 py-2 font-normal">EVENT</th>
              <th className="px-4 py-2 font-normal">DETECTION</th>
              <th className="px-4 py-2 font-normal">SCORE</th>
            </tr>
          </thead>
          <tbody>
            {recentEvents.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-sm text-muted">
                  No events yet. Run a live telemetry agent (see collectors/live_agent) to populate this view.
                </td>
              </tr>
            )}
            {recentEvents.map((e) => (
              <tr key={e.id} className="border-b border-hairline/50 hover:bg-panel-raised">
                <td className="px-4 py-2 font-mono text-xs text-muted">{new Date(e.time).toLocaleTimeString()}</td>
                <td className="px-4 py-2 font-mono text-xs text-ink">{e.host || '—'}</td>
                <td className="px-4 py-2 text-xs text-ink">{e.event_type}{e.event_action ? `.${e.event_action}` : ''}</td>
                <td className="px-4 py-2 text-xs text-muted">{e.detection_rule || '—'}</td>
                <td className="px-4 py-2">
                  <ClassificationBadge classification={scoreToClassification(e.threat_score)} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}