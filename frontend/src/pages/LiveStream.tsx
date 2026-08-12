import { useEffect, useState, useCallback, useRef, Fragment } from 'react';
import { Pause, Play, Search, X } from 'lucide-react';
import { api, openLiveSocket } from '../lib/api';
import type { EventRow } from '../lib/types';
import { ClassificationBadge } from '../components/ThreatScore';
import { scoreToClassification } from '../lib/classification';

function formatAddr(ip: string | null, port: number | null): string {
  if (!ip) return '—';
  const short = ip.length > 20 ? `${ip.slice(0, 18)}…` : ip;
  return port ? `${short}:${port}` : short;
}

// THREAT_ONLY_THRESHOLD matches the "MEDIUM" boundary in scoreToClassification -- events
// scoring below this are everyday telemetry, not something worth an analyst's attention.
const THREAT_ONLY_THRESHOLD = 50;

/**
 * Pulls out the single most relevant "why did this fire" detail for an event,
 * based on what actually caused it: the command line that ran, the domain/site
 * that was queried, the file that was touched, the connection that was made, etc.
 * This is what should jump out at a glance instead of having to open the row.
 */
function threatCause(e: EventRow): { label: string; value: string } {
  switch (e.event_type) {
    case 'process':
      return { label: 'Command', value: e.process_command_line || e.process_name || '—' };
    case 'dns':
      return { label: 'Site / domain', value: e.dns_query || '—' };
    case 'network':
      return {
        label: 'Connection',
        value: e.destination_ip ? formatAddr(e.destination_ip, e.destination_port) : '—',
      };
    case 'file':
      return { label: 'File', value: e.file_name || '—' };
    case 'authentication':
      return { label: 'Login', value: `${e.user || 'unknown user'} @ ${e.host || 'unknown host'}` };
    case 'scheduled_task':
      return { label: 'Scheduled task', value: e.event_action || '—' };
    default:
      return { label: 'App / process', value: e.process_name || e.event_action || '—' };
  }
}

export function LiveStream() {
  const [events, setEvents] = useState<EventRow[]>([]);
  const [paused, setPaused] = useState(false);
  const [search, setSearch] = useState('');
  const [classFilter, setClassFilter] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);
  const [lastRefreshed, setLastRefreshed] = useState<Date>(new Date());
  const [pageSize, setPageSize] = useState(100);
  const [hasMore, setHasMore] = useState(true);
  const [now, setNow] = useState<Date>(new Date());
  // Default view is threats-only: this page is meant to answer "what's actually
  // dangerous right now", not replay every routine process/network event.
  const [threatsOnly, setThreatsOnly] = useState(true);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  const threatsOnlyRef = useRef(threatsOnly);
  threatsOnlyRef.current = threatsOnly;

  const load = useCallback(async (size: number = pageSize) => {
    if (pausedRef.current) return;
    const res = await api.events(size, threatsOnlyRef.current ? THREAT_ONLY_THRESHOLD : undefined);
    setEvents(res.items);
    setHasMore(res.total > res.items.length);
    setLastRefreshed(new Date());
  }, [pageSize]);

  function loadMore() {
    setPageSize(pageSize + 100);
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [threatsOnly]);

  useEffect(() => {
    load();
    const ws = openLiveSocket('events');
    ws.onmessage = () => load();
    // Poll every second, per requirement -- the list should never feel more
    // than ~1s stale relative to the wall clock.
    const pollInterval = setInterval(load, 1000);
    // A separate 1s clock tick, decoupled from data fetches, so the header
    // clock is always live even if a fetch is briefly slow.
    const clockInterval = setInterval(() => setNow(new Date()), 1000);
    return () => {
      ws.close();
      clearInterval(pollInterval);
      clearInterval(clockInterval);
    };
  }, [load]);

  const filtered = events.filter((e) => {
    if (classFilter && scoreToClassification(e.threat_score) !== classFilter) return false;
    if (search) {
      const s = search.toLowerCase();
      return (
        (e.host || '').toLowerCase().includes(s) ||
        (e.user || '').toLowerCase().includes(s) ||
        e.event_type.toLowerCase().includes(s) ||
        (e.event_action || '').toLowerCase().includes(s) ||
        (e.detection_rule || '').toLowerCase().includes(s) ||
        (e.destination_ip || '').toLowerCase().includes(s) ||
        (e.source_ip || '').toLowerCase().includes(s) ||
        (e.process_name || '').toLowerCase().includes(s) ||
        (e.process_command_line || '').toLowerCase().includes(s) ||
        (e.dns_query || '').toLowerCase().includes(s) ||
        (e.file_name || '').toLowerCase().includes(s)
      );
    }
    return true;
  });

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-ink">Live Threat Stream</h1>
          <p className="text-sm text-muted">
            Continuously updating telemetry, newest first · now{' '}
            <span className="font-mono text-signal">{now.toLocaleTimeString()}</span>
            {' '}· last data refresh{' '}
            <span className="font-mono text-muted">{lastRefreshed.toLocaleTimeString()}</span>
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setThreatsOnly((t) => !t)}
            title={threatsOnly ? 'Showing MEDIUM and above only' : 'Showing all telemetry, including benign events'}
            className={`flex items-center gap-2 rounded border px-3 py-1.5 text-xs font-mono ${
              threatsOnly
                ? 'border-threat-critical/50 bg-threat-critical/10 text-threat-critical'
                : 'border-hairline bg-panel text-muted hover:bg-panel-raised'
            }`}
          >
            {threatsOnly ? 'THREATS ONLY' : 'ALL TELEMETRY'}
          </button>
          <button
            onClick={() => setPaused((p) => !p)}
            className="flex items-center gap-2 rounded border border-hairline bg-panel px-3 py-1.5 text-xs font-mono text-ink hover:bg-panel-raised"
          >
            {paused ? <Play size={13} /> : <Pause size={13} />}
            {paused ? 'RESUME' : 'PAUSE'}
          </button>
        </div>
      </div>

      <div className="flex gap-3">
        <div className="relative flex-1">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search host, user, event type, detection rule, IP, process…"
            className="w-full rounded border border-hairline bg-panel py-2 pl-9 pr-3 text-sm text-ink outline-none focus:border-signal"
          />
        </div>
        <select
          value={classFilter}
          onChange={(e) => setClassFilter(e.target.value)}
          className="rounded border border-hairline bg-panel px-3 py-2 text-sm text-ink outline-none focus:border-signal"
        >
          <option value="">All classifications</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>
      </div>

      <div className="overflow-x-auto rounded-lg border border-hairline bg-panel">
        <table className="w-full text-sm" style={{ minWidth: '1400px' }}>
          <thead>
            <tr className="border-b border-hairline text-left text-[11px] font-mono tracking-wide text-muted">
              <th className="whitespace-nowrap px-4 py-2 font-normal">TIME</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">SOURCE</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">HOST</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">USER</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">EVENT</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">CAUSE (command / site / file / app)</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">SRC ADDR</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">DST ADDR</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">PROTO</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">DETECTION</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">ATT&amp;CK</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">IOC</th>
              <th className="whitespace-nowrap px-4 py-2 font-normal">SCORE</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 && (
              <tr>
                <td colSpan={13} className="px-4 py-8 text-center text-sm text-muted">
                  No matching events.
                </td>
              </tr>
            )}
            {filtered.map((e) => (
              <Fragment key={e.id}>
                <tr
                  onClick={() => setExpanded(expanded === e.id ? null : e.id)}
                  className={`cursor-pointer border-b border-hairline/50 hover:bg-panel-raised ${expanded === e.id ? 'bg-panel-raised' : ''}`}
                >
                  <td className="whitespace-nowrap px-4 py-2 font-mono text-xs text-muted">{new Date(e.time).toLocaleTimeString()}</td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-muted">{e.source}</td>
                  <td className="whitespace-nowrap px-4 py-2 font-mono text-xs text-ink">{e.host || '—'}</td>
                  <td className="whitespace-nowrap px-4 py-2 font-mono text-xs text-ink">{e.user || '—'}</td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-ink">{e.event_type}{e.event_action ? `.${e.event_action}` : ''}</td>
                  <td className="max-w-[320px] truncate px-4 py-2 font-mono text-xs text-ink" title={`${threatCause(e).label}: ${threatCause(e).value}`}>
                    <span className="mr-1 text-[10px] uppercase text-muted">{threatCause(e).label}:</span>
                    {threatCause(e).value}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2 font-mono text-xs text-muted" title={e.source_ip || ''}>{formatAddr(e.source_ip, e.source_port)}</td>
                  <td className="whitespace-nowrap px-4 py-2 font-mono text-xs text-muted" title={e.destination_ip || ''}>{formatAddr(e.destination_ip, e.destination_port)}</td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-muted">{e.protocol ? e.protocol.toUpperCase() : '—'}</td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-threat-medium">{e.detection_rule || '—'}</td>
                  <td className="whitespace-nowrap px-4 py-2 font-mono text-xs text-muted">{e.attack_technique || '—'}</td>
                  <td className="whitespace-nowrap px-4 py-2 text-xs">
                    {e.threat_indicator_match ? (
                      e.threat_indicator_match.startsWith('LIVE:') ? (
                        <span
                          className="text-threat-critical font-semibold"
                          title={`Live threat-intel confidence: ${e.threat_intelligence_confidence ?? '—'}`}
                        >
                          LIVE: {e.threat_indicator_match.split(':')[1]}
                        </span>
                      ) : (
                        <span
                          className="text-threat-critical"
                          title={`Static IOC confidence: ${e.threat_intelligence_confidence ?? '—'}`}
                        >
                          IOC MATCH
                        </span>
                      )
                    ) : (
                      <span className="text-dim">—</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2">
                    <div className="flex items-center gap-2">
                      <ClassificationBadge classification={scoreToClassification(e.threat_score)} />
                      <span className="font-mono text-xs text-muted">{e.threat_score.toFixed(1)}</span>
                    </div>
                  </td>
                </tr>
                {expanded === e.id && (
                  <tr className="border-b border-hairline/50 bg-panel-raised/50">
                    <td colSpan={13} className="px-4 py-3">
                      <div className="mb-2 flex items-center justify-between">
                        <span className="font-mono text-xs text-signal">EVENT DETAIL</span>
                        <button
                          onClick={(ev) => { ev.stopPropagation(); setExpanded(null); }}
                          className="flex items-center gap-1 rounded px-2 py-1 text-xs text-muted hover:bg-hairline hover:text-ink"
                        >
                          <X size={12} /> close
                        </button>
                      </div>
                      <div className="grid grid-cols-4 gap-3 font-mono text-xs text-muted">
                        <div>event_id: <span className="break-all text-ink">{e.id}</span></div>
                        <div>status: <span className="text-ink">{e.status}</span></div>
                        <div>severity (raw rule field): <span className="text-ink">{e.severity}</span></div>
                        <div className="col-span-4">
                          {e.score_reasons?.map((r, i) => <div key={i}>{r.label} <strong>{r.points} pts</strong></div>)}
                          {e.source === 'cicflowmeter' && (e.flow_model ? 'Experimental · ' + e.flow_model + ' / ' + e.anomaly_score + '/100' : 'ML offline')}
                        </div>
                        <div>statistical_score: <span className="text-ink">{e.statistical_score.toFixed(1)}</span></div>
                        <div>behavior_score: <span className="text-ink">{e.behavior_score.toFixed(1)}</span></div>
                        <div>entity_risk: <span className="text-ink">{e.entity_risk.toFixed(1)}</span></div>
                        <div>full source ip: <span className="break-all text-ink">{e.source_ip || '—'}</span></div>
                        <div>full destination ip: <span className="break-all text-ink">{e.destination_ip || '—'}</span></div>
                        <div>full timestamp: <span className="text-ink">{new Date(e.time).toLocaleString()}</span></div>
                        <div className="col-span-4">full command line: <span className="break-all text-ink">{e.process_command_line || '—'}</span></div>
                        <div className="col-span-2">dns query / site visited: <span className="break-all text-ink">{e.dns_query || '—'}</span></div>
                        <div className="col-span-2">file: <span className="break-all text-ink">{e.file_name || '—'}</span></div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      {hasMore && (
        <div className="flex justify-center">
          <button
            onClick={loadMore}
            className="rounded border border-hairline bg-panel px-4 py-2 text-xs font-mono text-muted hover:bg-panel-raised hover:text-ink"
          >
            Load 100 more (showing {events.length} of {pageSize >= 100 ? 'many' : events.length})
          </button>
        </div>
      )}
    </div>
  );
}